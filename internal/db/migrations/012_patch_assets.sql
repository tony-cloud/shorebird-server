-- +goose Up
CREATE TABLE IF NOT EXISTS patch_asset_blobs (
    patch_id INTEGER NOT NULL REFERENCES patches(id) ON DELETE CASCADE,
    digest TEXT NOT NULL,
    size_bytes BIGINT NOT NULL,
    storage_key TEXT NOT NULL,
    committed BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (patch_id,digest)
);
CREATE TABLE IF NOT EXISTS patch_asset_manifests (
    patch_id INTEGER PRIMARY KEY REFERENCES patches(id) ON DELETE CASCADE,
    platform TEXT NOT NULL,
    manifest TEXT NOT NULL,
    digest TEXT NOT NULL,
    signature TEXT NOT NULL,
    asset_bytes BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS patch_asset_grants (
    token_hash TEXT PRIMARY KEY,
    organization_id INTEGER NOT NULL,
    patch_id INTEGER NOT NULL REFERENCES patch_asset_manifests(patch_id) ON DELETE CASCADE,
    expires_at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS patch_asset_grants_expiry ON patch_asset_grants(expires_at);
-- +goose Down
DROP TABLE patch_asset_grants;
DROP TABLE patch_asset_manifests;
DROP TABLE patch_asset_blobs;
