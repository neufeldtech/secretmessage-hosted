ALTER TABLE secrets ADD COLUMN delivery_mode TEXT NOT NULL DEFAULT 'slack';
ALTER TABLE secrets ADD COLUMN label TEXT;
ALTER TABLE secrets ADD COLUMN created_by_user_id TEXT;
ALTER TABLE secrets ADD COLUMN notify_on_open INTEGER NOT NULL DEFAULT 0;
