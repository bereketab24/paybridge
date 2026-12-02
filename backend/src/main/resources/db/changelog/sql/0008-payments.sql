--liquibase formatted sql

--changeset bereketab24:0008-payments splitStatements:false
--comment: Payments and processed Stripe events (SR-06, SR-09, SR-11). Both are tenant data under row-level security with no platform-admin policy: admins see only the aggregates that merchant_payment_summaries() returns.
CREATE TABLE payments (
    id                         UUID        PRIMARY KEY,
    merchant_id                UUID        NOT NULL REFERENCES merchants (id),
    amount                     BIGINT      NOT NULL CHECK (amount > 0 AND amount <= 1000000),
    currency                   TEXT        NOT NULL CHECK (currency IN ('pln', 'eur', 'usd')),
    description                TEXT        NOT NULL CHECK (length(description) BETWEEN 1 AND 200),
    status                     TEXT        NOT NULL CHECK (status IN ('OPEN', 'EXPIRED', 'PAID', 'PARTIALLY_REFUNDED', 'REFUNDED')),
    refunded_amount            BIGINT      NOT NULL DEFAULT 0 CHECK (refunded_amount >= 0 AND refunded_amount <= amount),
    stripe_checkout_session_id TEXT        UNIQUE,
    stripe_payment_intent_id   TEXT        UNIQUE,
    checkout_url               TEXT,
    created_by                 TEXT        NOT NULL,
    created_at                 TIMESTAMPTZ NOT NULL DEFAULT now(),
    paid_at                    TIMESTAMPTZ
);
CREATE INDEX payments_merchant_created_ix ON payments (merchant_id, created_at DESC);

ALTER TABLE payments ENABLE ROW LEVEL SECURITY;
CREATE POLICY payments_tenant ON payments FOR ALL
    USING (merchant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (merchant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
REVOKE DELETE, TRUNCATE ON payments FROM ${app_role};

-- One row per applied Stripe event, written in the same transaction as the event's effect, so a
-- redelivered event is recognised and skipped (SR-11).
CREATE TABLE webhook_events (
    event_id    TEXT        PRIMARY KEY,
    type        TEXT        NOT NULL,
    merchant_id UUID        NOT NULL REFERENCES merchants (id),
    outcome     TEXT        NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE webhook_events ENABLE ROW LEVEL SECURITY;
CREATE POLICY webhook_events_tenant ON webhook_events FOR ALL
    USING (merchant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (merchant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
REVOKE DELETE, TRUNCATE ON webhook_events FROM ${app_role};

-- Connect events name the connected account; this is the only way from that id to a tenant (SR-06).
CREATE FUNCTION merchant_for_stripe_account(p_account TEXT) RETURNS UUID
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
    SELECT id FROM merchants WHERE stripe_account_id = p_account
$$;

-- The platform admin's view of payments: counts and totals per merchant and currency, never rows.
CREATE FUNCTION merchant_payment_summaries()
RETURNS TABLE (merchant_id UUID, merchant_name TEXT, currency TEXT, payments BIGINT, paid_payments BIGINT, paid_amount BIGINT)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
#variable_conflict use_column
BEGIN
    IF coalesce(current_setting('app.platform_admin', true), '') <> 'on' THEN
        RAISE EXCEPTION 'merchant_payment_summaries is for platform admins only';
    END IF;
    RETURN QUERY
        SELECT m.id, m.name, p.currency, count(*), count(*) FILTER (WHERE p.status IN ('PAID', 'PARTIALLY_REFUNDED', 'REFUNDED')),
               coalesce(sum(p.amount) FILTER (WHERE p.status IN ('PAID', 'PARTIALLY_REFUNDED', 'REFUNDED')), 0)::bigint
        FROM merchants m JOIN payments p ON p.merchant_id = m.id
        GROUP BY m.id, m.name, p.currency
        ORDER BY m.name, p.currency;
END
$$;

REVOKE ALL ON FUNCTION merchant_for_stripe_account(TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION merchant_payment_summaries() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION merchant_for_stripe_account(TEXT) TO ${app_role};
GRANT EXECUTE ON FUNCTION merchant_payment_summaries() TO ${app_role};
--rollback DROP FUNCTION merchant_payment_summaries(); DROP FUNCTION merchant_for_stripe_account(TEXT); DROP TABLE webhook_events; DROP TABLE payments;
