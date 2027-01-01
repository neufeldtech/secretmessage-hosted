use secretmessage_core::{
    normalize_command, normalize_public_origin, MIN_PEPPER_LEN, RECOMMENDED_PEPPER_LEN,
};
use serde::Serialize;
use worker::js_sys::{self, Function, Reflect, Uint8Array};
use worker::wasm_bindgen::JsCast;
use worker::{console_error, console_log, console_warn, Date, Env, Error, Result};

pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

const SECRET_SIGNING: &str = "SLACK_SIGNING_SECRET";
const SECRET_BOT_TOKEN: &str = "SLACK_BOT_TOKEN";
const SECRET_PEPPER: &str = "APP_ENCRYPTION_KEY";

#[derive(Debug, Clone, Serialize)]
pub struct ConfigStatus {
    pub configured: bool,
    pub missing_secrets: Vec<&'static str>,
}

pub fn now_unix_secs() -> i64 {
    (Date::now().as_millis() / 1000) as i64
}

pub fn slack_command(env: &Env) -> String {
    let raw = env.var("SLACK_COMMAND").ok().map(|v| v.to_string());
    normalize_command(raw.as_deref())
}

pub fn allowed_team_id(env: &Env) -> Option<String> {
    env.var("ALLOWED_TEAM_ID")
        .ok()
        .map(|v| v.to_string().trim().to_string())
        .filter(|s| !s.is_empty())
}

pub fn public_origin(env: &Env) -> Option<String> {
    let raw = env.var("PUBLIC_ORIGIN").ok().map(|v| v.to_string());
    normalize_public_origin(raw.as_deref())
}

pub fn previous_encryption_key(env: &Env) -> Option<String> {
    env.secret("APP_ENCRYPTION_KEY_PREV")
        .ok()
        .map(|s| s.to_string().trim().to_string())
        .filter(|s| s.len() >= MIN_PEPPER_LEN)
}

pub fn admin_signing_key(env: &Env, encryption_key: &str) -> String {
    env.secret("ADMIN_SIGNING_KEY")
        .ok()
        .map(|s| s.to_string().trim().to_string())
        .filter(|s| s.len() >= MIN_PEPPER_LEN)
        .unwrap_or_else(|| encryption_key.to_string())
}

pub fn encryption_key_is_strong(env: &Env) -> bool {
    env.secret(SECRET_PEPPER)
        .ok()
        .map(|s| s.to_string().trim().len() >= RECOMMENDED_PEPPER_LEN)
        .unwrap_or(false)
}

pub fn slack_client_id(env: &Env) -> Option<String> {
    env.var("SLACK_CLIENT_ID")
        .ok()
        .map(|v| v.to_string().trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            env.secret("SLACK_CLIENT_ID")
                .ok()
                .map(|s| s.to_string().trim().to_string())
                .filter(|s| !s.is_empty())
        })
}

pub fn slack_client_secret(env: &Env) -> Option<String> {
    env.secret("SLACK_CLIENT_SECRET")
        .ok()
        .map(|s| s.to_string().trim().to_string())
        .filter(|s| !s.is_empty())
}

pub fn oauth_configured(env: &Env) -> bool {
    slack_client_id(env).is_some() && slack_client_secret(env).is_some()
}

pub fn slack_config_refresh_token_secret(env: &Env) -> Option<String> {
    env.secret("SLACK_CONFIG_REFRESH_TOKEN")
        .ok()
        .map(|s| s.to_string().trim().to_string())
        .filter(|s| !s.is_empty())
}

pub fn admin_user_ids_raw(env: &Env) -> Option<String> {
    env.var("ADMIN_USER_IDS")
        .ok()
        .map(|v| v.to_string())
        .filter(|s| !s.trim().is_empty())
}

pub fn static_bot_token(env: &Env) -> Option<String> {
    env.secret(SECRET_BOT_TOKEN)
        .ok()
        .map(|s| s.to_string().trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Checks which required secrets are configured without exposing secret values.
pub fn config_status_with_d1_token(env: &Env, has_d1_bot_token: bool) -> ConfigStatus {
    let mut missing = Vec::new();
    let signing_ok = env
        .secret(SECRET_SIGNING)
        .ok()
        .map(|s| !s.to_string().trim().is_empty())
        .unwrap_or(false);
    if !signing_ok {
        missing.push(SECRET_SIGNING);
    }
    if !has_d1_bot_token && static_bot_token(env).is_none() {
        missing.push(SECRET_BOT_TOKEN);
    }
    let pepper_ok = env
        .secret(SECRET_PEPPER)
        .ok()
        .map(|s| s.to_string().trim().len() >= MIN_PEPPER_LEN)
        .unwrap_or(false);
    if !pepper_ok {
        missing.push(SECRET_PEPPER);
    }
    ConfigStatus {
        configured: missing.is_empty(),
        missing_secrets: missing,
    }
}

/// Loads `SLACK_SIGNING_SECRET` and `APP_ENCRYPTION_KEY`, independent of static `SLACK_BOT_TOKEN`.
pub fn load_base_secrets(env: &Env) -> std::result::Result<(String, String), Vec<&'static str>> {
    let mut missing = Vec::new();

    let signing_secret = env
        .secret(SECRET_SIGNING)
        .ok()
        .map(|s| s.to_string().trim().to_string())
        .filter(|s| !s.is_empty());
    if signing_secret.is_none() {
        missing.push(SECRET_SIGNING);
    }

    let encryption_key = env
        .secret(SECRET_PEPPER)
        .ok()
        .map(|s| s.to_string().trim().to_string())
        .filter(|s| s.len() >= MIN_PEPPER_LEN);
    if encryption_key.is_none() {
        missing.push(SECRET_PEPPER);
    }

    match (signing_secret, encryption_key) {
        (Some(signing_secret), Some(encryption_key)) => Ok((signing_secret, encryption_key)),
        _ => Err(missing),
    }
}

/// Fills a fixed-size buffer using Web Crypto `crypto.getRandomValues`.
pub fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let global = js_sys::global();
    let crypto = Reflect::get(&global, &"crypto".into())
        .map_err(|_| Error::RustError("Web Crypto API unavailable".into()))?;
    let get_random_values = Reflect::get(&crypto, &"getRandomValues".into())
        .map_err(|_| Error::RustError("crypto.getRandomValues unavailable".into()))?
        .dyn_into::<Function>()
        .map_err(|_| Error::RustError("crypto.getRandomValues is not a function".into()))?;

    let arr = Uint8Array::new_with_length(N as u32);
    get_random_values
        .call1(&crypto, &arr)
        .map_err(|_| Error::RustError("crypto.getRandomValues failed".into()))?;

    let mut out = [0u8; N];
    arr.copy_to(&mut out);
    Ok(out)
}

pub fn log_info(event: &str, fields: serde_json::Value) {
    let line = serde_json::json!({
        "level": "info",
        "event": event,
        "fields": fields,
    });
    console_log!("{}", line);
}

pub fn log_warn(event: &str, fields: serde_json::Value) {
    let line = serde_json::json!({
        "level": "warn",
        "event": event,
        "fields": fields,
    });
    console_warn!("{}", line);
}

pub fn log_error(event: &str, fields: serde_json::Value) {
    let line = serde_json::json!({
        "level": "error",
        "event": event,
        "fields": fields,
    });
    console_error!("{}", line);
}
