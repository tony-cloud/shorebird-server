-- +goose Up
CREATE TABLE auth_sessions (
    id TEXT PRIMARY KEY NOT NULL,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    origin TEXT NOT NULL CHECK(origin IN ('console','cli','legacy')),
    ip_address TEXT NOT NULL,
    user_agent TEXT NOT NULL,
    last_used_ms BIGINT NOT NULL,
    expires_ms BIGINT NOT NULL,
    refresh_hash TEXT UNIQUE
);
CREATE INDEX auth_sessions_user ON auth_sessions(user_id, last_used_ms DESC, id);

CREATE TABLE api_keys (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
    account_id BIGINT REFERENCES service_accounts(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE CHECK(token_hash <> ''),
    name TEXT NOT NULL,
    created_ms BIGINT NOT NULL,
    last_used_ms BIGINT,
    expires_ms BIGINT,
    CHECK((user_id IS NULL) <> (account_id IS NULL))
);
CREATE INDEX api_keys_user ON api_keys(user_id, created_ms DESC, id DESC);
CREATE INDEX api_keys_account ON api_keys(account_id, created_ms DESC, id DESC);

-- +goose Down
DROP TABLE api_keys, auth_sessions;
