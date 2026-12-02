--liquibase formatted sql

--changeset bereketab24:0003-identity
--comment: Users, invitations and password reset tokens (SR-01 to SR-03). Identity tables sit outside row-level security because login happens before a tenant is known; only the identity module reads them.
CREATE TABLE users (
    id             UUID        PRIMARY KEY,
    email          TEXT        NOT NULL,
    password_hash  TEXT        NOT NULL,
    totp_secret    TEXT        NOT NULL,
    last_totp_step BIGINT      NOT NULL DEFAULT 0,
    role           TEXT        NOT NULL CHECK (role IN ('PLATFORM_ADMIN', 'MERCHANT_OWNER', 'MERCHANT_OPERATOR', 'AUDITOR')),
    merchant_id    UUID,
    status         TEXT        NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'DISABLED')),
    failed_logins  INT         NOT NULL DEFAULT 0,
    locked_until   TIMESTAMPTZ,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT users_admin_has_no_merchant CHECK ((role = 'PLATFORM_ADMIN') = (merchant_id IS NULL)),
    CONSTRAINT users_email_length CHECK (length(email) <= 254)
);
CREATE UNIQUE INDEX users_email_uq ON users (lower(email));
CREATE INDEX users_merchant_ix ON users (merchant_id);

CREATE TABLE invitations (
    id                    UUID        PRIMARY KEY,
    token_hash            TEXT        NOT NULL UNIQUE,
    email                 TEXT        NOT NULL,
    role                  TEXT        NOT NULL CHECK (role IN ('PLATFORM_ADMIN', 'MERCHANT_OWNER', 'MERCHANT_OPERATOR', 'AUDITOR')),
    merchant_id           UUID,
    invited_by            UUID        REFERENCES users (id),
    expires_at            TIMESTAMPTZ NOT NULL,
    consumed_at           TIMESTAMPTZ,
    pending_password_hash TEXT,
    pending_totp_secret   TEXT,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT invitations_admin_has_no_merchant CHECK ((role = 'PLATFORM_ADMIN') = (merchant_id IS NULL))
);

CREATE TABLE password_reset_tokens (
    id         UUID        PRIMARY KEY,
    token_hash TEXT        NOT NULL UNIQUE,
    user_id    UUID        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at    TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX password_reset_tokens_user_ix ON password_reset_tokens (user_id);
--rollback DROP TABLE password_reset_tokens; DROP TABLE invitations; DROP TABLE users;
