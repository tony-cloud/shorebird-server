-- +goose Up
ALTER TABLE apps ADD COLUMN archived_at TIMESTAMPTZ;
ALTER TABLE apps ADD COLUMN crash_reporting_enabled BOOLEAN NOT NULL DEFAULT FALSE;

CREATE TABLE release_production_settings (
    release_id INTEGER NOT NULL REFERENCES releases(id) ON DELETE CASCADE,
    platform TEXT NOT NULL CHECK (platform IN ('ios', 'android')),
    setting TEXT NOT NULL CHECK (setting IN ('automatic', 'production', 'not_production')),
    PRIMARY KEY (release_id, platform)
);

-- +goose Down
DROP TABLE release_production_settings;
ALTER TABLE apps DROP COLUMN crash_reporting_enabled;
ALTER TABLE apps DROP COLUMN archived_at;
