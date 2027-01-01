-- Cache the latest upstream GitHub Release tag checked by daily cron / Doctor
-- so admins see passive update notices on App Home and /upgrade without extra latency.
ALTER TABLE app_state ADD COLUMN latest_release_tag TEXT;
ALTER TABLE app_state ADD COLUMN latest_release_checked_at INTEGER;
