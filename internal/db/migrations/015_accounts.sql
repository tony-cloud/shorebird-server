-- +goose Up
ALTER TABLE users ADD COLUMN email_notifications_enabled BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE organizations ADD COLUMN updated_at TIMESTAMPTZ;

-- +goose Down
ALTER TABLE organizations DROP COLUMN updated_at;
ALTER TABLE users DROP COLUMN email_notifications_enabled;
