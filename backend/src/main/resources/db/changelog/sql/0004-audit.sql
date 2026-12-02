--liquibase formatted sql

--changeset bereketab24:0004-audit splitStatements:false
--comment: Append-only, hash-chained audit log (SR-17, T15). The runtime role can read its tenant's rows and append through audit_append(); it cannot insert, update or delete rows directly, so it cannot forge or rewrite history.
CREATE TABLE audit_log (
    seq          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    occurred_at  TIMESTAMPTZ NOT NULL,
    merchant_id  UUID,
    actor        TEXT        NOT NULL,
    actor_role   TEXT        NOT NULL,
    action       TEXT        NOT NULL,
    target_type  TEXT        NOT NULL,
    target_id    TEXT        NOT NULL,
    details      JSONB       NOT NULL,
    prev_hash    TEXT        NOT NULL,
    hash         TEXT        NOT NULL
);
CREATE INDEX audit_log_merchant_ix ON audit_log (merchant_id, seq DESC);

REVOKE ALL ON audit_log FROM ${app_role};
GRANT SELECT ON audit_log TO ${app_role};

ALTER TABLE audit_log ENABLE ROW LEVEL SECURITY;
-- Merchant users see their own merchant's entries; platform admins see platform events only.
CREATE POLICY audit_tenant_read ON audit_log FOR SELECT
    USING (merchant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY audit_platform_read ON audit_log FOR SELECT
    USING (merchant_id IS NULL AND current_setting('app.platform_admin', true) = 'on');

-- The hash covers every column of the entry and the previous entry's hash, so changing, deleting or
-- reordering any row breaks every hash after it.
CREATE FUNCTION audit_entry_hash(p_prev TEXT, p_seq BIGINT, p_at TIMESTAMPTZ, p_merchant UUID, p_actor TEXT,
                                 p_role TEXT, p_action TEXT, p_target_type TEXT, p_target_id TEXT, p_details JSONB)
RETURNS TEXT LANGUAGE sql IMMUTABLE AS $$
    SELECT encode(sha256(convert_to(concat_ws('|', p_prev, p_seq::text,
        to_char(p_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'), coalesce(p_merchant::text, '-'),
        p_actor, p_role, p_action, p_target_type, p_target_id, p_details::text), 'UTF8')), 'hex')
$$;

CREATE FUNCTION audit_append(p_merchant UUID, p_actor TEXT, p_role TEXT, p_action TEXT, p_target_type TEXT,
                             p_target_id TEXT, p_details JSONB)
RETURNS BIGINT LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
    v_tenant UUID := NULLIF(current_setting('app.tenant_id', true), '')::uuid;
    v_prev   TEXT;
    v_seq    BIGINT;
    v_at     TIMESTAMPTZ := clock_timestamp();
BEGIN
    -- A caller can only write entries for the tenant of its own transaction.
    IF p_merchant IS DISTINCT FROM v_tenant AND p_merchant IS NOT NULL THEN
        RAISE EXCEPTION 'audit entry tenant does not match the transaction tenant';
    END IF;
    -- One writer at a time, so the chain has no forks. Held until the caller's transaction ends.
    PERFORM pg_advisory_xact_lock(hashtext('paybridge.audit_log'));
    SELECT hash INTO v_prev FROM audit_log ORDER BY seq DESC LIMIT 1;
    v_prev := coalesce(v_prev, repeat('0', 64));
    v_seq := nextval(pg_get_serial_sequence('audit_log', 'seq'));
    INSERT INTO audit_log (seq, occurred_at, merchant_id, actor, actor_role, action, target_type, target_id,
                           details, prev_hash, hash)
    OVERRIDING SYSTEM VALUE
    VALUES (v_seq, v_at, p_merchant, p_actor, p_role, p_action, p_target_type, p_target_id, p_details, v_prev,
            audit_entry_hash(v_prev, v_seq, v_at, p_merchant, p_actor, p_role, p_action, p_target_type,
                             p_target_id, p_details));
    RETURN v_seq;
END
$$;

-- Returns the first entry whose hash or link is wrong, or NULL when the whole chain is intact.
CREATE FUNCTION audit_verify() RETURNS BIGINT LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
    r      audit_log%ROWTYPE;
    v_prev TEXT := repeat('0', 64);
BEGIN
    FOR r IN SELECT * FROM audit_log ORDER BY seq LOOP
        IF r.prev_hash <> v_prev OR r.hash <> audit_entry_hash(r.prev_hash, r.seq, r.occurred_at, r.merchant_id,
                r.actor, r.actor_role, r.action, r.target_type, r.target_id, r.details) THEN
            RETURN r.seq;
        END IF;
        v_prev := r.hash;
    END LOOP;
    RETURN NULL;
END
$$;

REVOKE ALL ON FUNCTION audit_append(UUID, TEXT, TEXT, TEXT, TEXT, TEXT, JSONB) FROM PUBLIC;
REVOKE ALL ON FUNCTION audit_verify() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION audit_append(UUID, TEXT, TEXT, TEXT, TEXT, TEXT, JSONB) TO ${app_role};
GRANT EXECUTE ON FUNCTION audit_verify() TO ${app_role};
--rollback DROP FUNCTION audit_verify(); DROP FUNCTION audit_append(UUID, TEXT, TEXT, TEXT, TEXT, TEXT, JSONB); DROP FUNCTION audit_entry_hash(TEXT, BIGINT, TIMESTAMPTZ, UUID, TEXT, TEXT, TEXT, TEXT, TEXT, JSONB); DROP TABLE audit_log;
