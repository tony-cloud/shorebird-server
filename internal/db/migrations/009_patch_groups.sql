-- +goose Up
CREATE TABLE patch_groups (
    id SERIAL PRIMARY KEY,
    app_id UUID NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (app_id, name),
    UNIQUE (app_id, id)
);

CREATE UNIQUE INDEX releases_app_id_id ON releases (app_id, id);
CREATE TABLE patch_group_releases (
    app_id UUID NOT NULL,
    group_id INTEGER NOT NULL,
    release_id INTEGER NOT NULL,
    PRIMARY KEY (group_id, release_id),
    FOREIGN KEY (app_id, group_id) REFERENCES patch_groups (app_id, id) ON DELETE CASCADE,
    FOREIGN KEY (app_id, release_id) REFERENCES releases (app_id, id) ON DELETE CASCADE
);
CREATE INDEX patch_group_releases_release ON patch_group_releases (release_id);

-- +goose Down
DROP TABLE patch_group_releases;
DROP INDEX releases_app_id_id;
DROP TABLE patch_groups;
