-- +goose Up
ALTER TABLE patches DROP CONSTRAINT patches_release_id_number_key;
ALTER TABLE patches ADD COLUMN platform TEXT NOT NULL DEFAULT '';
ALTER TABLE patches ADD CONSTRAINT patches_release_number_platform_key UNIQUE(release_id,number,platform);

-- Shared patch lifecycle columns
ALTER TABLE patches ADD COLUMN link_key TEXT;
ALTER TABLE patches ADD COLUMN git_sha TEXT;
ALTER TABLE patches ADD COLUMN git_dirty BOOLEAN;
ALTER TABLE patches ADD COLUMN rolled_back BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE patch_channels ADD COLUMN rollout TEXT;
CREATE INDEX idx_patch_link ON patches(release_id,link_key,number);
CREATE INDEX idx_patch_artifact_platform ON patch_artifacts(patch_id,platform,arch);

-- +goose Down
-- Refuse to collapse linked IDs that still have the same number.
ALTER TABLE patches ADD CONSTRAINT patches_release_id_number_key UNIQUE(release_id,number);
DROP INDEX idx_patch_link;
DROP INDEX idx_patch_artifact_platform;
ALTER TABLE patch_channels DROP COLUMN rollout;
ALTER TABLE patches DROP CONSTRAINT patches_release_number_platform_key,
    DROP COLUMN platform, DROP COLUMN link_key, DROP COLUMN git_sha,
    DROP COLUMN git_dirty, DROP COLUMN rolled_back;
