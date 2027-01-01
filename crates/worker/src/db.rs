use secretmessage_core::{
    format_api_token_scope_summary, ActiveApiTokenSummary, ActiveWebSecretSummary, UserPreferences,
};
use serde::{Deserialize, Deserializer};
use worker::wasm_bindgen::JsValue;
use worker::{D1Database, Result};

#[derive(Debug, Deserialize)]
struct UserPreferencesRow {
    always_open_modal: i64,
    default_expiry_preset: String,
    default_delivery: String,
}

#[derive(Debug, Deserialize)]
struct UserActiveWebSecretRow {
    id_hash: String,
    #[serde(default)]
    label: Option<String>,
    #[serde(deserialize_with = "deserialize_unix_ts")]
    expires_at: i64,
    #[serde(default)]
    notify_on_open: i64,
}

#[derive(Debug, Deserialize)]
pub struct StoredSecretRow {
    pub ciphertext: String,
    #[serde(deserialize_with = "deserialize_unix_ts")]
    pub expires_at: i64,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub created_by_user_id: Option<String>,
    #[serde(default)]
    pub notify_on_open: i64,
}

#[derive(Debug, Deserialize)]
pub struct WebSecretStatusRow {
    #[serde(deserialize_with = "deserialize_unix_ts")]
    pub expires_at: i64,
    #[serde(default)]
    pub label: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ActiveApiToken {
    pub token_id: String,
    pub name: String,
    #[serde(default, deserialize_with = "deserialize_opt_unix_ts")]
    pub last_used_at: Option<i64>,
    #[serde(default, deserialize_with = "deserialize_opt_unix_ts")]
    pub expires_at: Option<i64>,
    #[serde(default)]
    pub allowed_modes: Option<String>,
    #[serde(default)]
    pub allowed_targets: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ActiveApiTokenRow {
    token_id: String,
    name: String,
    token_prefix: String,
    #[serde(deserialize_with = "deserialize_unix_ts")]
    created_at: i64,
    #[serde(default, deserialize_with = "deserialize_opt_unix_ts")]
    last_used_at: Option<i64>,
    #[serde(default, deserialize_with = "deserialize_opt_unix_ts")]
    expires_at: Option<i64>,
    #[serde(default)]
    allowed_modes: Option<String>,
    #[serde(default)]
    allowed_targets: Option<String>,
}

pub struct NewApiTokenRow<'a> {
    pub token_id: &'a str,
    pub name: &'a str,
    pub token_hash: &'a str,
    pub token_prefix: &'a str,
    pub created_at: i64,
    pub created_by_user_id: Option<&'a str>,
    pub expires_at: Option<i64>,
    pub allowed_modes: Option<&'a str>,
    pub allowed_targets: Option<&'a str>,
}

pub struct NewSecretRow<'a> {
    pub id_hash: &'a str,
    pub ciphertext: &'a str,
    pub expires_at: i64,
    pub created_at: i64,
    pub delivery_mode: &'a str,
    pub label: Option<&'a str>,
    pub created_by_token_id: Option<&'a str>,
    pub created_by_user_id: Option<&'a str>,
    pub notify_on_open: bool,
}

#[derive(Debug, Clone, Default)]
pub struct AppState {
    pub app_id: Option<String>,
    pub team_id: Option<String>,
    pub bot_token_enc: Option<String>,
    pub config_refresh_token_enc: Option<String>,
    pub granted_scopes: Option<String>,
    pub home_tab_enabled: Option<bool>,
    pub events_verified_at: Option<i64>,
    pub latest_release_tag: Option<String>,
    #[allow(dead_code)]
    pub latest_release_checked_at: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct AppStateRow {
    #[serde(default)]
    app_id: Option<String>,
    #[serde(default)]
    team_id: Option<String>,
    #[serde(default)]
    bot_token_enc: Option<String>,
    #[serde(default)]
    config_refresh_token_enc: Option<String>,
    #[serde(default)]
    granted_scopes: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_unix_ts")]
    home_tab_enabled: Option<i64>,
    #[serde(default, deserialize_with = "deserialize_opt_unix_ts")]
    events_verified_at: Option<i64>,
    #[serde(default)]
    latest_release_tag: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_unix_ts")]
    latest_release_checked_at: Option<i64>,
}

fn deserialize_opt_unix_ts<'de, D>(deserializer: D) -> std::result::Result<Option<i64>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OptNum {
        Int(i64),
        Float(f64),
    }

    Ok(
        Option::<OptNum>::deserialize(deserializer)?.map(|n| match n {
            OptNum::Int(v) => v,
            OptNum::Float(v) => v as i64,
        }),
    )
}

fn opt_bool(val: Option<bool>) -> JsValue {
    match val {
        Some(true) => JsValue::from_f64(1.0),
        Some(false) => JsValue::from_f64(0.0),
        None => JsValue::NULL,
    }
}

fn opt_i64(val: Option<i64>) -> JsValue {
    match val {
        Some(v) => JsValue::from_f64(v as f64),
        None => JsValue::NULL,
    }
}

fn deserialize_unix_ts<'de, D>(deserializer: D) -> std::result::Result<i64, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Num {
        Int(i64),
        Float(f64),
    }

    match Num::deserialize(deserializer)? {
        Num::Int(v) => Ok(v),
        Num::Float(v) => Ok(v as i64),
    }
}

fn opt_str(val: Option<&str>) -> JsValue {
    match val {
        Some(s) => JsValue::from_str(s),
        None => JsValue::NULL,
    }
}

pub async fn ping_db(db: &D1Database) -> Result<()> {
    let _ = db
        .prepare("SELECT 1 AS ok")
        .first::<serde_json::Value>(None)
        .await?;
    Ok(())
}

pub async fn insert_secret(db: &D1Database, row: NewSecretRow<'_>) -> Result<()> {
    db.prepare(
        "INSERT INTO secrets (id_hash, ciphertext, expires_at, created_at, delivery_mode, label, created_by_token_id, created_by_user_id, notify_on_open) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
    )
    .bind(&[
        JsValue::from_str(row.id_hash),
        JsValue::from_str(row.ciphertext),
        JsValue::from_f64(row.expires_at as f64),
        JsValue::from_f64(row.created_at as f64),
        JsValue::from_str(row.delivery_mode),
        opt_str(row.label),
        opt_str(row.created_by_token_id),
        opt_str(row.created_by_user_id),
        JsValue::from_f64(if row.notify_on_open { 1.0 } else { 0.0 }),
    ])?
    .run()
    .await?;
    Ok(())
}

/// Atomically deletes and returns a secret row scoped to its delivery mode (`slack` or `web`).
pub async fn take_secret_atomic(
    db: &D1Database,
    id_hash: &str,
    delivery_mode: &str,
) -> Result<Option<StoredSecretRow>> {
    db.prepare(
        "DELETE FROM secrets WHERE id_hash = ?1 AND delivery_mode = ?2 RETURNING ciphertext, expires_at, label, created_by_user_id, notify_on_open",
    )
    .bind(&[JsValue::from_str(id_hash), JsValue::from_str(delivery_mode)])?
    .first::<StoredSecretRow>(None)
    .await
}

/// Returns non-secret metadata for an unopened external web-link secret without burning it.
pub async fn get_web_secret_status(
    db: &D1Database,
    id_hash: &str,
) -> Result<Option<WebSecretStatusRow>> {
    db.prepare("SELECT expires_at, label FROM secrets WHERE id_hash = ?1 AND delivery_mode = 'web'")
        .bind(&[JsValue::from_str(id_hash)])?
        .first::<WebSecretStatusRow>(None)
        .await
}

/// Deletes an unopened secret only if it was created by the specified API token.
pub async fn delete_secret_by_owner(
    db: &D1Database,
    id_hash: &str,
    token_id: &str,
) -> Result<bool> {
    let result = db
        .prepare("DELETE FROM secrets WHERE id_hash = ?1 AND created_by_token_id = ?2")
        .bind(&[JsValue::from_str(id_hash), JsValue::from_str(token_id)])?
        .run()
        .await?;
    let changes = result.meta()?.and_then(|meta| meta.changes).unwrap_or(0);
    Ok(changes > 0)
}

/// Deletes an unopened secret only if it was created by the specified Slack user.
pub async fn delete_secret_by_user(db: &D1Database, id_hash: &str, user_id: &str) -> Result<bool> {
    let result = db
        .prepare("DELETE FROM secrets WHERE id_hash = ?1 AND created_by_user_id = ?2")
        .bind(&[JsValue::from_str(id_hash), JsValue::from_str(user_id)])?
        .run()
        .await?;
    let changes = result.meta()?.and_then(|meta| meta.changes).unwrap_or(0);
    Ok(changes > 0)
}

/// Removes a secret unconditionally (used to roll back after Slack delivery failure).
pub async fn delete_secret_unconditional(db: &D1Database, id_hash: &str) -> Result<()> {
    db.prepare("DELETE FROM secrets WHERE id_hash = ?1")
        .bind(&[JsValue::from_str(id_hash)])?
        .run()
        .await?;
    Ok(())
}

pub async fn find_active_api_token(
    db: &D1Database,
    token_hash: &str,
    now_unix: i64,
) -> Result<Option<ActiveApiToken>> {
    db.prepare(
        "SELECT token_id, name, last_used_at, expires_at, allowed_modes, allowed_targets FROM api_tokens WHERE token_hash = ?1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?2)",
    )
    .bind(&[
        JsValue::from_str(token_hash),
        JsValue::from_f64(now_unix as f64),
    ])?
    .first::<ActiveApiToken>(None)
    .await
}

pub async fn insert_api_token(db: &D1Database, row: NewApiTokenRow<'_>) -> Result<()> {
    db.prepare(
        "INSERT INTO api_tokens (token_id, name, token_hash, token_prefix, created_at, created_by_user_id, expires_at, allowed_modes, allowed_targets) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
    )
    .bind(&[
        JsValue::from_str(row.token_id),
        JsValue::from_str(row.name),
        JsValue::from_str(row.token_hash),
        JsValue::from_str(row.token_prefix),
        JsValue::from_f64(row.created_at as f64),
        opt_str(row.created_by_user_id),
        opt_i64(row.expires_at),
        opt_str(row.allowed_modes),
        opt_str(row.allowed_targets),
    ])?
    .run()
    .await?;
    Ok(())
}

pub async fn list_active_api_tokens(
    db: &D1Database,
    limit: usize,
    now_unix: i64,
) -> Result<Vec<ActiveApiTokenSummary>> {
    let rows = db
        .prepare(
            "SELECT token_id, name, token_prefix, created_at, last_used_at, expires_at, allowed_modes, allowed_targets FROM api_tokens WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?1) ORDER BY created_at DESC LIMIT ?2",
        )
        .bind(&[
            JsValue::from_f64(now_unix as f64),
            JsValue::from_f64(limit as f64),
        ])?
        .all()
        .await?
        .results::<ActiveApiTokenRow>()?;

    Ok(rows
        .into_iter()
        .map(|r| {
            let scope_summary = format_api_token_scope_summary(
                r.allowed_modes.as_deref(),
                r.allowed_targets.as_deref(),
            );
            ActiveApiTokenSummary {
                token_id: r.token_id,
                name: r.name,
                token_prefix: r.token_prefix,
                created_at: r.created_at,
                last_used_at: r.last_used_at,
                expires_at: r.expires_at,
                scope_summary,
            }
        })
        .collect())
}

pub async fn revoke_api_token_by_id(
    db: &D1Database,
    token_id: &str,
    revoked_at: i64,
    revoked_by_user_id: Option<&str>,
) -> Result<bool> {
    let result = db
        .prepare("UPDATE api_tokens SET revoked_at = ?1, revoked_by_user_id = ?2 WHERE token_id = ?3 AND revoked_at IS NULL")
        .bind(&[
            JsValue::from_f64(revoked_at as f64),
            opt_str(revoked_by_user_id),
            JsValue::from_str(token_id),
        ])?
        .run()
        .await?;
    let changes = result.meta()?.and_then(|meta| meta.changes).unwrap_or(0);
    Ok(changes > 0)
}

pub async fn touch_api_token_last_used(
    db: &D1Database,
    token_id: &str,
    now_unix: i64,
) -> Result<()> {
    db.prepare("UPDATE api_tokens SET last_used_at = ?1 WHERE token_id = ?2")
        .bind(&[
            JsValue::from_f64(now_unix as f64),
            JsValue::from_str(token_id),
        ])?
        .run()
        .await?;
    Ok(())
}

pub async fn purge_expired(db: &D1Database, now_unix: i64) -> Result<usize> {
    let result = db
        .prepare("DELETE FROM secrets WHERE expires_at <= ?1")
        .bind(&[JsValue::from_f64(now_unix as f64)])?
        .run()
        .await?;
    let changes = result.meta()?.and_then(|meta| meta.changes).unwrap_or(0);
    Ok(changes)
}

pub async fn get_user_preferences(db: &D1Database, user_id: &str) -> Result<UserPreferences> {
    let row = db
        .prepare(
            "SELECT always_open_modal, default_expiry_preset, default_delivery FROM user_preferences WHERE user_id = ?1",
        )
        .bind(&[JsValue::from_str(user_id)])?
        .first::<UserPreferencesRow>(None)
        .await?;

    Ok(match row {
        Some(r) => UserPreferences {
            always_open_modal: r.always_open_modal != 0,
            default_expiry_preset: r.default_expiry_preset,
            default_delivery: r.default_delivery,
        }
        .sanitized(),
        None => UserPreferences::default(),
    })
}

pub async fn upsert_user_preferences(
    db: &D1Database,
    user_id: &str,
    prefs: &UserPreferences,
    updated_at: i64,
) -> Result<()> {
    let clean = prefs.sanitized();
    db.prepare(
        "INSERT INTO user_preferences (user_id, always_open_modal, default_expiry_preset, default_delivery, updated_at) VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT(user_id) DO UPDATE SET always_open_modal = excluded.always_open_modal, default_expiry_preset = excluded.default_expiry_preset, default_delivery = excluded.default_delivery, updated_at = excluded.updated_at",
    )
    .bind(&[
        JsValue::from_str(user_id),
        JsValue::from_f64(if clean.always_open_modal { 1.0 } else { 0.0 }),
        JsValue::from_str(&clean.default_expiry_preset),
        JsValue::from_str(&clean.default_delivery),
        JsValue::from_f64(updated_at as f64),
    ])?
    .run()
    .await?;
    Ok(())
}

pub async fn list_user_active_web_secrets(
    db: &D1Database,
    user_id: &str,
    now_unix: i64,
) -> Result<Vec<ActiveWebSecretSummary>> {
    let rows = db
        .prepare(
            "SELECT id_hash, label, expires_at, notify_on_open FROM secrets WHERE created_by_user_id = ?1 AND delivery_mode = 'web' AND expires_at > ?2 ORDER BY created_at DESC LIMIT 15",
        )
        .bind(&[
            JsValue::from_str(user_id),
            JsValue::from_f64(now_unix as f64),
        ])?
        .all()
        .await?
        .results::<UserActiveWebSecretRow>()?;

    Ok(rows
        .into_iter()
        .map(|r| ActiveWebSecretSummary {
            id_hash: r.id_hash,
            label: r.label,
            expires_at: r.expires_at,
            notify_on_open: r.notify_on_open != 0,
        })
        .collect())
}

pub async fn get_app_state(db: &D1Database) -> Result<AppState> {
    let row = db
        .prepare(
            "SELECT app_id, team_id, bot_token_enc, config_refresh_token_enc, granted_scopes, home_tab_enabled, events_verified_at, latest_release_tag, latest_release_checked_at FROM app_state WHERE id = 1",
        )
        .first::<AppStateRow>(None)
        .await?;

    Ok(match row {
        Some(r) => AppState {
            app_id: r.app_id,
            team_id: r.team_id,
            bot_token_enc: r.bot_token_enc,
            config_refresh_token_enc: r.config_refresh_token_enc,
            granted_scopes: r.granted_scopes,
            home_tab_enabled: r.home_tab_enabled.map(|v| v != 0),
            events_verified_at: r.events_verified_at,
            latest_release_tag: r.latest_release_tag,
            latest_release_checked_at: r.latest_release_checked_at,
        },
        None => AppState::default(),
    })
}

pub async fn update_app_telemetry(
    db: &D1Database,
    app_id: Option<&str>,
    team_id: Option<&str>,
    granted_scopes: Option<&str>,
    home_tab_enabled: Option<bool>,
    events_verified_at: Option<i64>,
    now_unix: i64,
) -> Result<()> {
    db.prepare(
        "INSERT INTO app_state (id, app_id, team_id, granted_scopes, home_tab_enabled, events_verified_at, updated_at) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT(id) DO UPDATE SET app_id = COALESCE(app_state.app_id, excluded.app_id), team_id = COALESCE(app_state.team_id, excluded.team_id), granted_scopes = COALESCE(excluded.granted_scopes, app_state.granted_scopes), home_tab_enabled = COALESCE(excluded.home_tab_enabled, app_state.home_tab_enabled), events_verified_at = COALESCE(excluded.events_verified_at, app_state.events_verified_at), updated_at = excluded.updated_at",
    )
    .bind(&[
        opt_str(app_id),
        opt_str(team_id),
        opt_str(granted_scopes),
        opt_bool(home_tab_enabled),
        opt_i64(events_verified_at),
        JsValue::from_f64(now_unix as f64),
    ])?
    .run()
    .await?;
    Ok(())
}

pub async fn save_oauth_bot_token(
    db: &D1Database,
    app_id: Option<&str>,
    team_id: &str,
    bot_token_enc: &str,
    granted_scopes: &str,
    now_unix: i64,
) -> Result<()> {
    db.prepare(
        "INSERT INTO app_state (id, app_id, team_id, bot_token_enc, granted_scopes, token_updated_at, updated_at) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?5) ON CONFLICT(id) DO UPDATE SET app_id = COALESCE(app_state.app_id, excluded.app_id), team_id = COALESCE(app_state.team_id, excluded.team_id), bot_token_enc = excluded.bot_token_enc, granted_scopes = excluded.granted_scopes, token_updated_at = excluded.token_updated_at, updated_at = excluded.updated_at",
    )
    .bind(&[
        opt_str(app_id),
        JsValue::from_str(team_id),
        JsValue::from_str(bot_token_enc),
        JsValue::from_str(granted_scopes),
        JsValue::from_f64(now_unix as f64),
    ])?
    .run()
    .await?;
    Ok(())
}

pub async fn save_config_refresh_token(
    db: &D1Database,
    expected_prev_enc: Option<&str>,
    refresh_token_enc: &str,
    now_unix: i64,
) -> Result<bool> {
    let result = match expected_prev_enc {
        Some(prev) => {
            db.prepare(
                "UPDATE app_state SET config_refresh_token_enc = ?1, updated_at = ?2 WHERE id = 1 AND config_refresh_token_enc = ?3",
            )
            .bind(&[
                JsValue::from_str(refresh_token_enc),
                JsValue::from_f64(now_unix as f64),
                JsValue::from_str(prev),
            ])?
            .run()
            .await?
        }
        None => {
            db.prepare(
                "INSERT INTO app_state (id, config_refresh_token_enc, updated_at) VALUES (1, ?1, ?2) ON CONFLICT(id) DO UPDATE SET config_refresh_token_enc = excluded.config_refresh_token_enc, updated_at = excluded.updated_at WHERE app_state.config_refresh_token_enc IS NULL",
            )
            .bind(&[
                JsValue::from_str(refresh_token_enc),
                JsValue::from_f64(now_unix as f64),
            ])?
            .run()
            .await?
        }
    };
    let changes = result.meta()?.and_then(|meta| meta.changes).unwrap_or(0);
    Ok(changes > 0)
}

pub async fn record_manifest_synced(db: &D1Database, now_unix: i64) -> Result<()> {
    db.prepare(
        "INSERT INTO app_state (id, manifest_synced_at, home_tab_enabled, updated_at) VALUES (1, ?1, 1, ?1) ON CONFLICT(id) DO UPDATE SET manifest_synced_at = excluded.manifest_synced_at, home_tab_enabled = 1, updated_at = excluded.updated_at",
    )
    .bind(&[JsValue::from_f64(now_unix as f64)])?
    .run()
    .await?;
    Ok(())
}

pub async fn save_latest_release_tag(db: &D1Database, tag: &str, now_unix: i64) -> Result<()> {
    db.prepare(
        "INSERT INTO app_state (id, latest_release_tag, latest_release_checked_at, updated_at) VALUES (1, ?1, ?2, ?2) ON CONFLICT(id) DO UPDATE SET latest_release_tag = excluded.latest_release_tag, latest_release_checked_at = excluded.latest_release_checked_at, updated_at = excluded.updated_at",
    )
    .bind(&[
        JsValue::from_str(tag),
        JsValue::from_f64(now_unix as f64),
    ])?
    .run()
    .await?;
    Ok(())
}
