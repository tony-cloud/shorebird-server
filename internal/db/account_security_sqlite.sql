-- The first creation and default change commit together. Later restarts keep administrator edits.
UPDATE settings SET value='false', updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now')
WHERE key IN ('registration_enabled', 'sso_registration_enabled') AND lower(value) IN ('true', 'yes', '1')
    AND NOT EXISTS (SELECT 1 FROM sqlite_schema WHERE type='table' AND name='account_invitations');

CREATE TABLE IF NOT EXISTS account_invitations (
    email TEXT PRIMARY KEY NOT NULL CHECK(email <> ''),
    token_hash TEXT NOT NULL UNIQUE CHECK(token_hash <> ''),
    invited_by INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS account_mfa (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    version BIGINT NOT NULL CHECK(version > 0),
    email_enabled BOOLEAN NOT NULL,
    passkeys_json TEXT NOT NULL,
    recovery_hashes_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS account_sso_links (
    issuer TEXT NOT NULL CHECK(issuer <> ''),
    subject TEXT NOT NULL CHECK(subject <> ''),
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (issuer, subject),
    UNIQUE (issuer, user_id)
);
