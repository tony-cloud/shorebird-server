-- +goose Up
ALTER TABLE releases DROP CONSTRAINT releases_selection_protocol_check;
ALTER TABLE releases ADD CHECK (selection_protocol IN (1,2,3));
ALTER TABLE release_namespace_reservations DROP CONSTRAINT release_namespace_reservations_selection_protocol_check;
ALTER TABLE release_namespace_reservations ADD CHECK (selection_protocol IN (1,2,3));

-- Shared selection v3 tables
CREATE TABLE v3_authorities(release_id INTEGER NOT NULL REFERENCES releases(id) ON DELETE CASCADE, generation BIGINT NOT NULL, digest TEXT NOT NULL, document TEXT NOT NULL, PRIMARY KEY(release_id,generation), UNIQUE(release_id,digest));
CREATE TABLE v3_targets(release_id INTEGER NOT NULL REFERENCES releases(id) ON DELETE CASCADE, target_id TEXT NOT NULL, platform TEXT NOT NULL, arch TEXT NOT NULL, document TEXT NOT NULL, PRIMARY KEY(release_id,target_id), UNIQUE(release_id,platform,arch));
-- A deleted release cannot relinquish an update key or change a historical role.
CREATE TABLE v3_signer_reservations(key_id TEXT PRIMARY KEY, role TEXT NOT NULL, release_identity TEXT NOT NULL);
CREATE TABLE v3_receipts(release_id INTEGER NOT NULL REFERENCES releases(id) ON DELETE CASCADE, principal TEXT NOT NULL, route TEXT NOT NULL, request_id TEXT NOT NULL, digest TEXT NOT NULL, receipt TEXT NOT NULL, PRIMARY KEY(release_id,principal,route,request_id));
CREATE TABLE v3_statements(release_id INTEGER NOT NULL REFERENCES releases(id) ON DELETE CASCADE, artifact_id INTEGER PRIMARY KEY REFERENCES patch_artifacts(id) ON DELETE CASCADE, patch_id INTEGER NOT NULL REFERENCES patches(id) ON DELETE CASCADE, target_id TEXT NOT NULL, digest TEXT NOT NULL, document TEXT NOT NULL, verified BOOLEAN NOT NULL DEFAULT FALSE, UNIQUE(release_id,patch_id,target_id));
CREATE TABLE v3_patch_status(release_id INTEGER NOT NULL REFERENCES releases(id) ON DELETE CASCADE, patch_id INTEGER PRIMARY KEY REFERENCES patches(id) ON DELETE CASCADE, status TEXT NOT NULL);
CREATE TABLE v3_platforms(release_id INTEGER NOT NULL REFERENCES releases(id) ON DELETE CASCADE, platform TEXT NOT NULL, ever_active BOOLEAN NOT NULL, active BOOLEAN NOT NULL, PRIMARY KEY(release_id,platform));
CREATE TABLE v3_mappings(release_id INTEGER NOT NULL REFERENCES releases(id) ON DELETE CASCADE, scope TEXT NOT NULL, document TEXT NOT NULL, PRIMARY KEY(release_id,scope));
CREATE TABLE v3_assignments(release_id INTEGER NOT NULL REFERENCES releases(id) ON DELETE CASCADE, scope TEXT NOT NULL, document TEXT NOT NULL, PRIMARY KEY(release_id,scope));
CREATE TABLE v3_bindings(release_id INTEGER NOT NULL REFERENCES releases(id) ON DELETE CASCADE, scope TEXT NOT NULL, document TEXT NOT NULL, PRIMARY KEY(release_id,scope));
CREATE TABLE v3_challenges(release_id INTEGER NOT NULL REFERENCES releases(id) ON DELETE CASCADE, digest TEXT PRIMARY KEY, scope TEXT NOT NULL, expires BIGINT NOT NULL, consumed BOOLEAN NOT NULL DEFAULT FALSE, document TEXT NOT NULL);
CREATE INDEX v3_challenges_scope ON v3_challenges(release_id,scope,expires);
CREATE TABLE v3_deliveries(release_id INTEGER NOT NULL REFERENCES releases(id) ON DELETE CASCADE, scope TEXT NOT NULL, document TEXT NOT NULL, PRIMARY KEY(release_id,scope));
-- +goose Down
-- Downgrading would remove permanent authority reservations.
SELECT 1/0;
