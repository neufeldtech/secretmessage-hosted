CREATE TABLE IF NOT EXISTS app_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    app_id TEXT,
    team_id TEXT,
    bot_token_enc TEXT,
    config_refresh_token_enc TEXT,
    granted_scopes TEXT,
    home_tab_enabled INTEGER,
    events_verified_at INTEGER,
    token_updated_at INTEGER,
    manifest_synced_at INTEGER,
    updated_at INTEGER NOT NULL
);
