-- +goose Up
CREATE TABLE IF NOT EXISTS build_runs (
    id BIGSERIAL PRIMARY KEY,
    app_id UUID NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    actor INTEGER REFERENCES users(id) ON DELETE SET NULL,
    run_id TEXT NOT NULL,
    command TEXT NOT NULL,
    platform TEXT NOT NULL,
    outcome TEXT NOT NULL,
    dry_run BOOLEAN NOT NULL,
    release_id INTEGER REFERENCES releases(id) ON DELETE SET NULL,
    patch_id INTEGER REFERENCES patches(id) ON DELETE SET NULL,
    record TEXT NOT NULL,
    upload_id BIGINT REFERENCES build_uploads(id) ON DELETE SET NULL,
    shared_by TEXT,
    created_at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS build_runs_history ON build_runs(app_id,id);
CREATE TABLE IF NOT EXISTS build_symbols (
    app_id UUID NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    target_id INTEGER NOT NULL,
    platform TEXT NOT NULL,
    arch TEXT NOT NULL,
    upload_id BIGINT NOT NULL REFERENCES build_uploads(id) ON DELETE CASCADE,
    expires_at BIGINT NOT NULL,
    PRIMARY KEY(app_id,kind,target_id,platform,arch)
);
-- +goose Down
DROP TABLE build_symbols;
DROP TABLE build_runs;
