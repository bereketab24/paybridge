--liquibase formatted sql

--changeset bereketab24:0005-merchants splitStatements:false
--comment: Merchants (tenants) under row-level security (SR-06, D4). Merchant users see only their own row; platform admins see merchant metadata, which this table holds, and never payments, which live in their own tables without an admin policy.
CREATE TABLE merchants (
    id                       UUID        PRIMARY KEY,
    name                     TEXT        NOT NULL CHECK (length(name) BETWEEN 2 AND 120),
    status                   TEXT        NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'SUSPENDED')),
    -- SR-07: refunds above this amount, in minor units of the payment currency, need a second owner.
    refund_approval_threshold BIGINT     NOT NULL DEFAULT 10000 CHECK (refund_approval_threshold >= 0),
    stripe_account_id        TEXT        UNIQUE,
    payout_last4             TEXT        CHECK (payout_last4 ~ '^[0-9]{4}$'),
    created_at               TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE merchants ENABLE ROW LEVEL SECURITY;
CREATE POLICY merchants_tenant_read ON merchants FOR SELECT
    USING (id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY merchants_tenant_update ON merchants FOR UPDATE
    USING (id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY merchants_platform_admin ON merchants FOR ALL
    USING (current_setting('app.platform_admin', true) = 'on')
    WITH CHECK (current_setting('app.platform_admin', true) = 'on');
REVOKE DELETE, TRUNCATE ON merchants FROM ${app_role};

ALTER TABLE users ADD CONSTRAINT users_merchant_fk FOREIGN KEY (merchant_id) REFERENCES merchants (id);
ALTER TABLE invitations ADD CONSTRAINT invitations_merchant_fk FOREIGN KEY (merchant_id) REFERENCES merchants (id);

-- Login and API-key checks run before a tenant is known, so they ask this one question through a
-- definer function instead of reading the table.
CREATE FUNCTION merchant_is_active(p_merchant UUID) RETURNS BOOLEAN
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
    SELECT EXISTS (SELECT 1 FROM merchants WHERE id = p_merchant AND status = 'ACTIVE')
$$;
REVOKE ALL ON FUNCTION merchant_is_active(UUID) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION merchant_is_active(UUID) TO ${app_role};
--rollback DROP FUNCTION merchant_is_active(UUID); ALTER TABLE invitations DROP CONSTRAINT invitations_merchant_fk; ALTER TABLE users DROP CONSTRAINT users_merchant_fk; DROP TABLE merchants;

--changeset bereketab24:0006-mfa-reset
--comment: Owner- or admin-initiated MFA reset (SR-02). Tokens are single use, stored hashed, valid 72 hours; the pending secret is encrypted until confirmed.
CREATE TABLE mfa_reset_tokens (
    id                  UUID        PRIMARY KEY,
    token_hash          TEXT        NOT NULL UNIQUE,
    user_id             UUID        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    requested_by        UUID        NOT NULL REFERENCES users (id),
    expires_at          TIMESTAMPTZ NOT NULL,
    used_at             TIMESTAMPTZ,
    pending_totp_secret TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX mfa_reset_tokens_user_ix ON mfa_reset_tokens (user_id);
--rollback DROP TABLE mfa_reset_tokens;
