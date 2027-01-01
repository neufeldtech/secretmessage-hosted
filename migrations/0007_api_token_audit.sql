ALTER TABLE api_tokens ADD COLUMN created_by_user_id TEXT;
ALTER TABLE api_tokens ADD COLUMN revoked_by_user_id TEXT;
