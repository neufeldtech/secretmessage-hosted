use serde::{Deserialize, Deserializer};
use worker::wasm_bindgen::JsValue;
use worker::{D1Database, Result};

#[derive(Debug, Deserialize)]
pub struct StoredSecretRow {
    pub ciphertext: String,
    #[serde(deserialize_with = "deserialize_unix_ts")]
    pub expires_at: i64,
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

pub async fn ping_db(db: &D1Database) -> Result<()> {
    let _ = db
        .prepare("SELECT 1 AS ok")
        .first::<serde_json::Value>(None)
        .await?;
    Ok(())
}

pub async fn insert_secret(
    db: &D1Database,
    id_hash: &str,
    ciphertext: &str,
    expires_at: i64,
    created_at: i64,
) -> Result<()> {
    db.prepare(
        "INSERT INTO secrets (id_hash, ciphertext, expires_at, created_at) VALUES (?1, ?2, ?3, ?4)",
    )
    .bind(&[
        JsValue::from_str(id_hash),
        JsValue::from_str(ciphertext),
        JsValue::from_f64(expires_at as f64),
        JsValue::from_f64(created_at as f64),
    ])?
    .run()
    .await?;
    Ok(())
}

/// Atomically deletes and returns a secret row so concurrent clicks cannot double-read it.
pub async fn take_secret_atomic(db: &D1Database, id_hash: &str) -> Result<Option<StoredSecretRow>> {
    db.prepare("DELETE FROM secrets WHERE id_hash = ?1 RETURNING ciphertext, expires_at")
        .bind(&[JsValue::from_str(id_hash)])?
        .first::<StoredSecretRow>(None)
        .await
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
