use secretmessage_core::{normalize_command, MIN_PEPPER_LEN};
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

pub struct AppSecrets {
    pub signing_secret: String,
    pub bot_token: String,
    pub encryption_key: String,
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

/// Checks which required secrets are configured without exposing secret values.
pub fn config_status(env: &Env) -> ConfigStatus {
    let mut missing = Vec::new();
    for name in [SECRET_SIGNING, SECRET_BOT_TOKEN] {
        let present = env
            .secret(name)
            .ok()
            .map(|s| !s.to_string().trim().is_empty())
            .unwrap_or(false);
        if !present {
            missing.push(name);
        }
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

pub fn load_secrets(env: &Env) -> std::result::Result<AppSecrets, Vec<&'static str>> {
    let mut missing = Vec::new();

    let signing_secret = env
        .secret(SECRET_SIGNING)
        .ok()
        .map(|s| s.to_string().trim().to_string())
        .filter(|s| !s.is_empty());
    if signing_secret.is_none() {
        missing.push(SECRET_SIGNING);
    }

    let bot_token = env
        .secret(SECRET_BOT_TOKEN)
        .ok()
        .map(|s| s.to_string().trim().to_string())
        .filter(|s| !s.is_empty());
    if bot_token.is_none() {
        missing.push(SECRET_BOT_TOKEN);
    }

    let encryption_key = env
        .secret(SECRET_PEPPER)
        .ok()
        .map(|s| s.to_string().trim().to_string())
        .filter(|s| s.len() >= MIN_PEPPER_LEN);
    if encryption_key.is_none() {
        missing.push(SECRET_PEPPER);
    }

    match (signing_secret, bot_token, encryption_key) {
        (Some(signing_secret), Some(bot_token), Some(encryption_key)) => Ok(AppSecrets {
            signing_secret,
            bot_token,
            encryption_key,
        }),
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
