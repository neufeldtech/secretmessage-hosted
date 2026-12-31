CREATE TABLE IF NOT EXISTS user_preferences (
    user_id TEXT PRIMARY KEY NOT NULL,
    always_open_modal INTEGER NOT NULL DEFAULT 1,
    default_expiry_preset TEXT NOT NULL DEFAULT '7d',
    default_delivery TEXT NOT NULL DEFAULT 'slack',
    updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_secrets_created_by_user_id
    ON secrets (created_by_user_id, delivery_mode, expires_at);
