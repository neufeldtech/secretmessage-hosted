DROP INDEX IF EXISTS idx_secrets_created_by_user_id;
CREATE INDEX IF NOT EXISTS idx_secrets_user_web_recent
    ON secrets (created_by_user_id, created_at DESC, expires_at)
    WHERE delivery_mode = 'web' AND created_by_user_id IS NOT NULL;

DROP INDEX IF EXISTS idx_api_tokens_revoked_at;
CREATE INDEX IF NOT EXISTS idx_api_tokens_active_created
    ON api_tokens (created_at DESC)
    WHERE revoked_at IS NULL;
