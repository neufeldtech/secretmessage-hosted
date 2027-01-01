ALTER TABLE api_tokens ADD COLUMN expires_at INTEGER;
ALTER TABLE api_tokens ADD COLUMN allowed_modes TEXT;
ALTER TABLE api_tokens ADD COLUMN allowed_targets TEXT;
