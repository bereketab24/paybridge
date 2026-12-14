--liquibase formatted sql

--changeset bereketab24:0009-refunds
--comment: Refunds with maker-checker approval (SR-07) and idempotency keys (SR-08). Tenant data under row-level security; never deleted.
CREATE TABLE refunds (
    id                 UUID        PRIMARY KEY,
    merchant_id        UUID        NOT NULL REFERENCES merchants (id),
    payment_id         UUID        NOT NULL REFERENCES payments (id),
    amount             BIGINT      NOT NULL CHECK (amount > 0),
    status             TEXT        NOT NULL CHECK (status IN ('PENDING_APPROVAL', 'PROCESSING', 'SUCCEEDED', 'FAILED', 'REJECTED')),
    idempotency_key    TEXT        NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 100),
    requested_by       UUID        NOT NULL,
    requested_by_label TEXT        NOT NULL,
    decided_by         UUID,
    stripe_refund_id   TEXT        UNIQUE,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    decided_at         TIMESTAMPTZ,
    CONSTRAINT refunds_idempotency_uq UNIQUE (merchant_id, idempotency_key),
    -- SR-07 in the schema too: whoever decides a refund is never whoever asked for it.
    CONSTRAINT refunds_maker_checker CHECK (decided_by IS NULL OR decided_by <> requested_by)
);
CREATE INDEX refunds_payment_ix ON refunds (payment_id);
CREATE INDEX refunds_merchant_created_ix ON refunds (merchant_id, created_at DESC);

ALTER TABLE refunds ENABLE ROW LEVEL SECURITY;
CREATE POLICY refunds_tenant ON refunds FOR ALL
    USING (merchant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (merchant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
REVOKE DELETE, TRUNCATE ON refunds FROM ${app_role};
--rollback DROP TABLE refunds;
