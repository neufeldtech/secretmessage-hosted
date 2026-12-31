use secretmessage_core::{ActiveWebSecretSummary, UserPreferences};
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
) -> Result<Option<ActiveApiToken>> {
    db.prepare("SELECT token_id, name FROM api_tokens WHERE token_hash = ?1 AND revoked_at IS NULL")
        .bind(&[JsValue::from_str(token_hash)])?
        .first::<ActiveApiToken>(None)
        .await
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
