--liquibase formatted sql

--changeset bereketab24:0007-api-keys splitStatements:false
--comment: Merchant API keys (SR-12, T09). Only a SHA-256 hash of each key is stored. Keys are tenant data under row-level security; authentication, which happens before a tenant is known, looks a key up through a definer function by its public identifier only.
CREATE TABLE api_keys (
    id           UUID        PRIMARY KEY,
    merchant_id  UUID        NOT NULL REFERENCES merchants (id),
    key_id       TEXT        NOT NULL UNIQUE CHECK (key_id ~ '^[a-z0-9]{8}$'),
    secret_hash  TEXT        NOT NULL CHECK (secret_hash ~ '^[0-9a-f]{64}$'),
    label        TEXT        NOT NULL CHECK (length(label) BETWEEN 1 AND 80),
    created_by   UUID        NOT NULL REFERENCES users (id),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at TIMESTAMPTZ,
    revoked_at   TIMESTAMPTZ
);
CREATE INDEX api_keys_merchant_ix ON api_keys (merchant_id);

ALTER TABLE api_keys ENABLE ROW LEVEL SECURITY;
CREATE POLICY api_keys_tenant ON api_keys FOR ALL
    USING (merchant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (merchant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
-- Revocation is a timestamp, never a deletion, so key history stays auditable.
REVOKE DELETE, TRUNCATE ON api_keys FROM ${app_role};

CREATE FUNCTION api_key_lookup(p_key_id TEXT)
RETURNS TABLE (id UUID, merchant_id UUID, secret_hash TEXT)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
    SELECT k.id, k.merchant_id, k.secret_hash
    FROM api_keys k JOIN merchants m ON m.id = k.merchant_id
    WHERE k.key_id = p_key_id AND k.revoked_at IS NULL AND m.status = 'ACTIVE'
$$;

-- Records use at most once a minute per key, so authentication does not write on every request.
CREATE FUNCTION api_key_mark_used(p_id UUID) RETURNS VOID
LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$
    UPDATE api_keys SET last_used_at = now()
    WHERE id = p_id AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')
$$;

REVOKE ALL ON FUNCTION api_key_lookup(TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION api_key_mark_used(UUID) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION api_key_lookup(TEXT) TO ${app_role};
GRANT EXECUTE ON FUNCTION api_key_mark_used(UUID) TO ${app_role};
--rollback DROP FUNCTION api_key_mark_used(UUID); DROP FUNCTION api_key_lookup(TEXT); DROP TABLE api_keys;
