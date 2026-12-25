-- Bound TOTP verification attempts and remember the last accepted time step so
-- a code cannot be replayed inside the drift window.
ALTER TABLE console_account
    ADD COLUMN mfa_failed_attempts integer NOT NULL DEFAULT 0,
    ADD COLUMN mfa_locked_until timestamptz,
    ADD COLUMN totp_last_step bigint;
