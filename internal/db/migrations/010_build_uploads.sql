-- +goose Up
CREATE TABLE IF NOT EXISTS build_uploads (
    id BIGSERIAL PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    app_id UUID NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    organization_id INTEGER NOT NULL,
    release_id INTEGER REFERENCES releases(id) ON DELETE CASCADE,
    patch_id INTEGER REFERENCES patches(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('asset','release','patch','debug_bundle')),
    platform TEXT NOT NULL,
    arch TEXT NOT NULL,
    compression TEXT NOT NULL,
    size_bytes BIGINT NOT NULL CHECK (size_bytes >= 0),
    expected_hash TEXT NOT NULL,
    received BIGINT NOT NULL DEFAULT 0,
    expires_at BIGINT NOT NULL,
    storage_key TEXT,
    digest TEXT
);
CREATE INDEX IF NOT EXISTS build_uploads_patch ON build_uploads(patch_id,kind);
CREATE INDEX IF NOT EXISTS build_uploads_expiry ON build_uploads(expires_at);
CREATE TABLE IF NOT EXISTS build_upload_chunks (
    upload_id BIGINT NOT NULL REFERENCES build_uploads(id) ON DELETE CASCADE,
    byte_offset BIGINT NOT NULL,
    body BYTEA NOT NULL,
    PRIMARY KEY (upload_id,byte_offset)
);
-- +goose Down
DROP TABLE build_upload_chunks;
DROP TABLE build_uploads;
