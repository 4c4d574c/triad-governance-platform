-- Console accounts may hold a TOTP factor; sessions record when it was verified.
ALTER TABLE console_account
    ADD COLUMN totp_secret bytea,
    ADD COLUMN totp_enabled boolean NOT NULL DEFAULT false;

ALTER TABLE console_session ADD COLUMN mfa_verified_at timestamptz;
