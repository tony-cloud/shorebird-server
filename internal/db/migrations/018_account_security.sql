-- +goose Up
INSERT INTO settings (key, value) VALUES
    ('registration_enabled', 'false'),
    ('sso_registration_enabled', 'false')
ON CONFLICT (key) DO UPDATE SET value='false', updated_at=NOW()
WHERE lower(settings.value) IN ('true', 'yes', '1');

CREATE TABLE account_invitations (
    email TEXT PRIMARY KEY NOT NULL CHECK(email <> ''),
    token_hash TEXT NOT NULL UNIQUE CHECK(token_hash <> ''),
    invited_by INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_ms BIGINT NOT NULL
);

CREATE TABLE account_mfa (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    version BIGINT NOT NULL CHECK(version > 0),
    email_enabled BOOLEAN NOT NULL,
    passkeys_json TEXT NOT NULL,
    recovery_hashes_json TEXT NOT NULL
);

CREATE TABLE account_sso_links (
    issuer TEXT NOT NULL CHECK(issuer <> ''),
    subject TEXT NOT NULL CHECK(subject <> ''),
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (issuer, subject),
    UNIQUE (issuer, user_id)
);

-- +goose Down
DROP TABLE account_sso_links;
DROP TABLE account_mfa;
DROP TABLE account_invitations;
