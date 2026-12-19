-- +goose Up
CREATE TABLE IF NOT EXISTS crash_groups (
    id BIGSERIAL PRIMARY KEY,
    release_id INTEGER NOT NULL REFERENCES releases(id) ON DELETE CASCADE,
    platform TEXT NOT NULL,
    patch_number INTEGER NOT NULL,
    arch TEXT NOT NULL,
    exception_class_id INTEGER,
    signal INTEGER,
    signature TEXT NOT NULL,
    raw_frames TEXT NOT NULL,
    resolved_frames TEXT,
    title TEXT NOT NULL,
    event_count BIGINT NOT NULL,
    first_seen_us BIGINT NOT NULL,
    last_seen_us BIGINT NOT NULL,
    UNIQUE (release_id, platform, patch_number, signature)
);

CREATE TABLE IF NOT EXISTS crash_events (
    id BIGSERIAL PRIMARY KEY,
    group_id BIGINT NOT NULL REFERENCES crash_groups(id) ON DELETE CASCADE,
    resolved_frames TEXT,
    occurred_us BIGINT NOT NULL,
    created_us BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_crash_group_events ON crash_events(group_id, occurred_us DESC, id DESC);

-- +goose Down
DROP TABLE crash_events;
DROP TABLE crash_groups;
