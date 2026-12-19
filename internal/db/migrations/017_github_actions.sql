-- +goose Up
-- Deleting trust must revoke access without clearing the replay history.
CREATE TABLE github_actions_grants (
    replay_hash TEXT PRIMARY KEY NOT NULL CHECK(replay_hash <> ''),
    token_hash TEXT NOT NULL UNIQUE CHECK(token_hash <> ''),
    audience TEXT NOT NULL CHECK(audience <> ''),
    organization_id INTEGER NOT NULL,
    account_id BIGINT NOT NULL,
    rule_id INTEGER REFERENCES service_account_trust_rules(id) ON DELETE SET NULL,
    expires_ms BIGINT NOT NULL,
    replay_until_ms BIGINT NOT NULL
);
CREATE INDEX github_actions_grants_rule ON github_actions_grants(rule_id);
CREATE INDEX github_actions_grants_cleanup ON github_actions_grants(replay_until_ms, expires_ms);

-- +goose Down
DROP TABLE github_actions_grants;
