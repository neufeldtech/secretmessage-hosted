use crate::config::{
    admin_signing_key, admin_user_ids_raw, allowed_team_id, config_status_with_d1_token,
    encryption_key_is_strong, load_base_secrets, log_error, log_info, log_warn, now_unix_secs,
    oauth_configured, previous_encryption_key, public_origin, random_bytes, slack_client_id,
    slack_client_secret, slack_command, slack_config_refresh_token_secret, static_bot_token,
    APP_VERSION,
};
use crate::db::{
    delete_secret_by_owner, delete_secret_by_user, delete_secret_unconditional,
    find_active_api_token, get_app_state, get_user_preferences, get_web_secret_status,
    insert_api_token, insert_secret, list_active_api_tokens, list_user_active_web_secrets, ping_db,
    record_manifest_synced, revoke_api_token_by_id, save_config_refresh_token,
    save_latest_release_tag, save_oauth_bot_token, take_secret_atomic, touch_api_token_last_used,
    update_app_telemetry, upsert_user_preferences, ActiveApiToken, AppState, NewApiTokenRow,
    NewSecretRow,
};
use crate::html::{
    render_home_page, render_oauth_result_page, render_setup_page, render_upgrade_page,
    render_web_reveal_page, HomePageModel, UpgradePageModel,
};
use crate::slack_http::{
    auth_test, check_user_workspace_admin, exchange_oauth_v2_code, fetch_latest_github_release_tag,
    get_bot_info, lookup_user_by_email, open_dm_channel, open_modal, post_chat_message,
    post_response_url, publish_home_view, push_modal, rotate_config_token, update_app_manifest,
    update_modal, SlackApiError,
};
use futures_util::StreamExt;
use secretmessage_core::slack_ui::{
    DELIVERY_MODE_ACTION_ID, DELIVERY_MODE_BLOCK_ID, DELIVERY_SLACK, DELIVERY_WEB_NOTIFY,
    DELIVERY_WEB_SILENT, EXPIRY_DATETIME_ACTION_ID, EXPIRY_DATETIME_BLOCK_ID, INLINE_MODE_INSTANT,
    PREF_DELIVERY_ACTION_ID, PREF_DELIVERY_BLOCK_ID, PREF_EXPIRY_ACTION_ID, PREF_EXPIRY_BLOCK_ID,
    PREF_INLINE_MODE_ACTION_ID, PREF_INLINE_MODE_BLOCK_ID, SECRET_LABEL_ACTION_ID,
    SECRET_LABEL_BLOCK_ID, SECRET_TEXT_ACTION_ID, SECRET_TEXT_BLOCK_ID,
};
use secretmessage_core::{
    api_token_prefix, build_api_docs_modal, build_api_secret_chat_message,
    build_api_token_created_modal, build_api_tokens_modal, build_app_home_view,
    build_create_api_token_modal, build_create_secret_modal, build_delete_original,
    build_error_ephemeral, build_modal_validation_errors, build_modal_view_update_response,
    build_oauth_authorize_url, build_preferences_modal, build_revealed_secret_ephemeral,
    build_revoked_ephemeral, build_secret_envelope, build_token_reconnect_ephemeral,
    build_upgrade_guide_modal, build_web_link_ephemeral, build_web_opened_notification,
    check_admin_allowlist, classify_slack_bot_icon_url, decrypt_token_v1, decrypt_v1,
    default_expiry, derive_upgrade_csrf_token, encode_api_token, encode_api_token_id,
    encode_secret_id, encrypt_token_v1, encrypt_v1, evaluate_upgrade, expiry_preset_secs,
    extract_bearer_token, extract_cookie, extract_interaction_payload,
    format_api_token_scope_summary, has_dm_alert_scopes, hash_api_token, hash_secret_id,
    is_delivery_target_permitted, is_newer_version, is_same_origin_post, is_valid_api_token_id,
    is_valid_id_hash, is_valid_secret_id, is_valid_slack_app_id, modal_expiry_after,
    normalize_allowed_modes, normalize_allowed_targets, normalize_expiry_preset,
    normalize_scopes_csv, parse_api_token_expiry_days, parse_form_param, parse_scopes_csv,
    parse_slack_event, parse_slash_command, render_slack_manifest_json, sign_oauth_state,
    sign_upgrade_handoff_token, sign_upgrade_token, slack_app_general_url, validate_api_token_name,
    validate_create_secret_request, validate_expiry_timestamp, validate_label,
    validate_response_url, verify_oauth_state, verify_slack_signature, verify_upgrade_csrf_token,
    verify_upgrade_handoff_token, verify_upgrade_token, AppHomeApiTokens, AppHomeDoctorSummary,
    CreateSecretRequest, CryptoError, DeliveryTarget, InteractionPayload, ModalMetadata,
    PreferencesModalMetadata, SlackEventEnvelope, UpgradeNotice, UserPreferences,
    ACTION_DELETE_EPHEMERAL, ACTION_EXPIRY_PRESET_1D, ACTION_EXPIRY_PRESET_4H,
    ACTION_EXPIRY_PRESET_7D, ACTION_EXPIRY_PRESET_SELECT, ACTION_HOME_PREF_DELIVERY,
    ACTION_HOME_PREF_EXPIRY, ACTION_HOME_PREF_INLINE_MODE, ACTION_HOME_REVOKE_API_TOKEN,
    ACTION_HOME_REVOKE_WEB_SECRET, ACTION_HOME_RUN_DOCTOR, ACTION_MODAL_REVOKE_API_TOKEN,
    ACTION_OPEN_API_DOCS_MODAL, ACTION_OPEN_API_TOKENS_MODAL, ACTION_OPEN_APP_SETTINGS,
    ACTION_OPEN_CREATE_API_TOKEN_MODAL, ACTION_OPEN_LOGO_DOWNLOAD, ACTION_OPEN_PREFERENCES,
    ACTION_OPEN_UPGRADE_GUIDE_MODAL, ACTION_OPEN_UPGRADE_URL, ACTION_READ_SECRET,
    ACTION_REVOKE_SECRET, API_TOKENS_MODAL_CALLBACK_ID, API_TOKEN_CREATED_MODAL_CALLBACK_ID,
    API_TOKEN_EXPIRY_30D, API_TOKEN_EXPIRY_365D, API_TOKEN_EXPIRY_90D, API_TOKEN_EXPIRY_ACTION_ID,
    API_TOKEN_EXPIRY_BLOCK_ID, API_TOKEN_ID_RANDOM_LEN, API_TOKEN_MODES_ACTION_ID,
    API_TOKEN_MODES_ALL, API_TOKEN_MODES_BLOCK_ID, API_TOKEN_NAME_ACTION_ID,
    API_TOKEN_NAME_BLOCK_ID, API_TOKEN_RANDOM_LEN, API_TOKEN_TARGETS_ACTION_ID,
    API_TOKEN_TARGETS_BLOCK_ID, CREATE_API_TOKEN_MODAL_CALLBACK_ID, MAX_MODAL_INPUT_CHARS,
    MAX_SECRET_CHARS, MAX_UI_API_TOKENS, MODAL_CALLBACK_ID, NONCE_LEN, OAUTH_STATE_TTL_SECS,
    PREFERENCES_MODAL_CALLBACK_ID, REQUIRED_BOT_SCOPES, SECRET_ID_RANDOM_LEN,
    TOKEN_PURPOSE_SLACK_BOT, TOKEN_PURPOSE_SLACK_CONFIG_REFRESH, UPGRADE_TOKEN_TTL_SECS,
};
use serde_json::{json, Value};
use worker::{Context, D1Database, Env, Method, Request, Response, Result};

const MAX_SLASH_BODY_BYTES: usize = 64 * 1024;
const MAX_INTERACTIVE_BODY_BYTES: usize = 128 * 1024;
const MAX_EVENTS_BODY_BYTES: usize = 64 * 1024;
const MAX_API_BODY_BYTES: usize = 64 * 1024;
const MAX_FORM_BODY_BYTES: usize = 4 * 1024;
const API_TOKEN_LAST_USED_MIN_INTERVAL_SECS: i64 = 300;
const UPGRADE_SESSION_COOKIE_HTTP: &str = "sm_upgrade_session";
const UPGRADE_SESSION_COOKIE_HTTPS: &str = "__Host-sm_upgrade_session";
const OAUTH_STATE_COOKIE: &str = "sm_oauth_state";
const PUBLIC_RATE_LIMITER_BINDING: &str = "PUBLIC_RATE_LIMITER";
const API_RATE_LIMITER_BINDING: &str = "API_RATE_LIMITER";

fn client_ip_key(req: &Request) -> String {
    req.headers()
        .get("cf-connecting-ip")
        .ok()
        .flatten()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}

async fn enforce_rate_limit(env: &Env, binding: &str, key: String) -> bool {
    let Ok(limiter) = env.rate_limiter(binding) else {
        return true;
    };
    match limiter.limit(key).await {
        Ok(outcome) => outcome.success,
        Err(err) => {
            log_warn(
                "rate_limiter_error",
                json!({ "binding": binding, "error": err.to_string() }),
            );
            true
        }
    }
}

fn rate_limited_json() -> Result<Response> {
    let mut resp = no_store_json_status(
        429,
        &json!({
            "ok": false,
            "error": "rate_limited",
            "message": "Too many requests. Please wait a moment and try again.",
        }),
    )?;
    let _ = resp.headers_mut().set("Retry-After", "60");
    Ok(resp)
}

fn rate_limited_text() -> Result<Response> {
    let mut resp = Response::error("Too Many Requests", 429)?;
    let _ = resp.headers_mut().set("Retry-After", "60");
    let _ = resp.headers_mut().set("Cache-Control", "no-store");
    Ok(resp)
}

fn upgrade_session_cookie_name(secure: bool) -> &'static str {
    if secure {
        UPGRADE_SESSION_COOKIE_HTTPS
    } else {
        UPGRADE_SESSION_COOKIE_HTTP
    }
}
const LOGO_SVG: &str = include_str!("../../../assets/logo.svg");
const LOGO_PNG: &[u8] = include_bytes!("../../../assets/logo.png");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TokenSource {
    OAuthD1,
    WorkerSecret,
}

impl TokenSource {
    fn as_str(self) -> &'static str {
        match self {
            TokenSource::OAuthD1 => "oauth_d1",
            TokenSource::WorkerSecret => "worker_secret",
        }
    }
}

fn decrypt_v1_with_fallback(
    env: &Env,
    ciphertext: &str,
    secret_id: &str,
    primary_key: &str,
) -> std::result::Result<String, CryptoError> {
    match decrypt_v1(ciphertext, secret_id, primary_key) {
        Ok(pt) => Ok(pt),
        Err(primary_err) => {
            if let Some(prev_key) = previous_encryption_key(env) {
                if prev_key != primary_key {
                    return decrypt_v1(ciphertext, secret_id, &prev_key);
                }
            }
            Err(primary_err)
        }
    }
}

fn decrypt_token_v1_with_fallback(
    env: &Env,
    ciphertext: &str,
    purpose: &str,
    primary_key: &str,
) -> std::result::Result<String, CryptoError> {
    match decrypt_token_v1(ciphertext, purpose, primary_key) {
        Ok(pt) => Ok(pt),
        Err(primary_err) => {
            if let Some(prev_key) = previous_encryption_key(env) {
                if prev_key != primary_key {
                    return decrypt_token_v1(ciphertext, purpose, &prev_key);
                }
            }
            Err(primary_err)
        }
    }
}

fn fallback_static_bot_token(
    env: &Env,
    source: TokenSource,
    current_token: &str,
) -> Option<String> {
    if source != TokenSource::OAuthD1 {
        return None;
    }
    static_bot_token(env).filter(|st| st != current_token)
}

fn resolve_bot_token(
    env: &Env,
    encryption_key: &str,
    state: &AppState,
) -> Option<(String, TokenSource)> {
    if let Some(ref enc) = state.bot_token_enc {
        match decrypt_token_v1_with_fallback(env, enc, TOKEN_PURPOSE_SLACK_BOT, encryption_key) {
            Ok(tok) if !tok.trim().is_empty() => return Some((tok, TokenSource::OAuthD1)),
            Ok(_) => {}
            Err(err) => {
                log_error(
                    "oauth_bot_token_decrypt_failed",
                    json!({ "error": err.to_string() }),
                );
            }
        }
    }
    static_bot_token(env).map(|tok| (tok, TokenSource::WorkerSecret))
}

async fn load_app_state_safe(db: Option<&D1Database>) -> AppState {
    let Some(db) = db else {
        return AppState::default();
    };
    match get_app_state(db).await {
        Ok(s) => s,
        Err(err) => {
            log_warn("load_app_state_failed", json!({ "error": err.to_string() }));
            AppState::default()
        }
    }
}

fn api_secrets_endpoint(origin: &str) -> String {
    format!("{}/api/v1/secrets", origin.trim_end_matches('/'))
}

async fn probe_db_and_app_state(db: Option<&D1Database>) -> (bool, AppState) {
    let Some(db) = db else {
        return (false, AppState::default());
    };
    match get_app_state(db).await {
        Ok(state) => (true, state),
        Err(err) => {
            log_warn("load_app_state_failed", json!({ "error": err.to_string() }));
            (ping_db(db).await.is_ok(), AppState::default())
        }
    }
}

#[derive(Debug, Clone)]
struct HomeDoctorFlags {
    team_pinned: bool,
    pinned_team_id: Option<String>,
    admin_restricted: bool,
    oauth_configured: bool,
    manifest_sync_configured: bool,
    token_source: Option<&'static str>,
    weak_encryption_key: bool,
}

fn build_home_doctor_flags(
    env: &Env,
    state: &AppState,
    token_source: Option<&'static str>,
) -> HomeDoctorFlags {
    let pinned_team_id = allowed_team_id(env);
    HomeDoctorFlags {
        team_pinned: pinned_team_id.is_some(),
        pinned_team_id,
        admin_restricted: admin_user_ids_raw(env).is_some(),
        oauth_configured: oauth_configured(env),
        manifest_sync_configured: state.config_refresh_token_enc.is_some()
            || slack_config_refresh_token_secret(env).is_some(),
        token_source,
        weak_encryption_key: !encryption_key_is_strong(env),
    }
}

async fn resolve_bot_context(
    env: &Env,
    db: Option<&D1Database>,
    encryption_key: &str,
) -> std::result::Result<(String, TokenSource, AppState), Vec<&'static str>> {
    let app_state = load_app_state_safe(db).await;
    let Some((bot_token, token_source)) = resolve_bot_token(env, encryption_key, &app_state) else {
        return Err(vec!["SLACK_BOT_TOKEN"]);
    };
    Ok((bot_token, token_source, app_state))
}

fn is_token_disconnected_error(code: &str) -> bool {
    matches!(
        code,
        "invalid_auth" | "token_revoked" | "not_authed" | "account_inactive"
    )
}

async fn resolve_is_admin_csv(
    admin_csv: Option<&str>,
    bot_token: Option<&str>,
    user_id: &str,
) -> bool {
    if let Some(allowed) = check_admin_allowlist(admin_csv, user_id) {
        return allowed;
    }
    let Some(tok) = bot_token.filter(|s| !s.trim().is_empty()) else {
        return false;
    };
    match check_user_workspace_admin(tok, user_id).await {
        Ok(is_admin) => is_admin,
        Err(err) => {
            log_warn(
                "admin_users_info_check_failed",
                json!({ "code": err.code, "status": err.status }),
            );
            false
        }
    }
}

async fn resolve_is_admin(env: &Env, bot_token: Option<&str>, user_id: &str) -> bool {
    let csv = admin_user_ids_raw(env);
    resolve_is_admin_csv(csv.as_deref(), bot_token, user_id).await
}

fn build_upgrade_notice_if_admin(
    origin: &str,
    encryption_key: &str,
    state: &AppState,
    team_id: &str,
    user_id: &str,
    is_admin: bool,
    now: i64,
) -> Option<UpgradeNotice> {
    if !is_admin {
        return None;
    }
    let eval = evaluate_upgrade(state.granted_scopes.as_deref(), state.home_tab_enabled);
    if !eval.needs_upgrade() {
        return None;
    }
    let tok = sign_upgrade_handoff_token(encryption_key, team_id, user_id, now)?;
    Some(UpgradeNotice {
        summary: eval.short_slack_summary(),
        upgrade_url: format!("{}/upgrade#{tok}", origin.trim_end_matches('/')),
    })
}

#[allow(clippy::too_many_arguments)]
async fn build_upgrade_url_if_admin(
    env: &Env,
    origin: &str,
    encryption_key: &str,
    bot_token: Option<&str>,
    team_id: &str,
    user_id: &str,
    now: i64,
) -> Option<String> {
    if !resolve_is_admin(env, bot_token, user_id).await {
        return None;
    }
    let signing_key = admin_signing_key(env, encryption_key);
    let token = sign_upgrade_handoff_token(&signing_key, team_id, user_id, now)?;
    Some(format!("{}/upgrade#{token}", origin.trim_end_matches('/')))
}

#[allow(clippy::too_many_arguments)]
async fn build_upgrade_notice_for_user(
    env: &Env,
    origin: &str,
    encryption_key: &str,
    bot_token: Option<&str>,
    state: &AppState,
    team_id: &str,
    user_id: &str,
    now: i64,
) -> Option<UpgradeNotice> {
    let eval = evaluate_upgrade(state.granted_scopes.as_deref(), state.home_tab_enabled);
    if !eval.needs_upgrade() {
        return None;
    }
    let upgrade_url = build_upgrade_url_if_admin(
        env,
        origin,
        encryption_key,
        bot_token,
        team_id,
        user_id,
        now,
    )
    .await?;
    Some(UpgradeNotice {
        summary: eval.short_slack_summary(),
        upgrade_url,
    })
}

#[allow(clippy::too_many_arguments)]
async fn maybe_sync_app_telemetry(
    db: &D1Database,
    state: &AppState,
    app_id: Option<&str>,
    team_id: Option<&str>,
    raw_scopes: Option<&str>,
    home_tab_enabled: Option<bool>,
    events_verified_at: Option<i64>,
    now: i64,
) {
    let next_app_id = if state.app_id.is_none() {
        app_id.map(str::trim).filter(|s| is_valid_slack_app_id(s))
    } else {
        None
    };
    let next_team_id = if state.team_id.is_none() {
        team_id.map(str::trim).filter(|s| !s.is_empty())
    } else {
        None
    };
    let normalized_scopes = raw_scopes
        .map(normalize_scopes_csv)
        .filter(|s| !s.is_empty());
    let next_scopes = normalized_scopes
        .as_deref()
        .filter(|s| state.granted_scopes.as_deref() != Some(*s));
    let next_home = home_tab_enabled.filter(|b| state.home_tab_enabled != Some(*b));
    let next_events = events_verified_at.filter(|_| state.events_verified_at.is_none());

    if next_app_id.is_none()
        && next_team_id.is_none()
        && next_scopes.is_none()
        && next_home.is_none()
        && next_events.is_none()
    {
        return;
    }

    if let Err(err) = update_app_telemetry(
        db,
        next_app_id,
        next_team_id,
        next_scopes,
        next_home,
        next_events,
        now,
    )
    .await
    {
        log_warn(
            "update_app_telemetry_failed",
            json!({ "error": err.to_string() }),
        );
    }
}

fn cookie_header(name: &str, value: &str, path: &str, max_age: i64, secure: bool) -> String {
    let sec = if secure { "; Secure" } else { "" };
    format!("{name}={value}; HttpOnly; SameSite=Lax; Path={path}; Max-Age={max_age}{sec}")
}

fn redirect_with_cookies(status: u16, location: &str, cookies: &[String]) -> Result<Response> {
    let mut resp = Response::empty()?.with_status(status);
    let headers = resp.headers_mut();
    let _ = headers.set("Location", location);
    let _ = headers.set("Cache-Control", "no-store");
    let _ = headers.set("Referrer-Policy", "no-referrer");
    for c in cookies {
        let _ = headers.append("Set-Cookie", c);
    }
    Ok(resp)
}

fn no_store_html_page(
    body: String,
    script_nonce: Option<&str>,
    cookies: &[String],
    secure: bool,
) -> Result<Response> {
    let mut resp = Response::from_html(body)?;
    let headers = resp.headers_mut();
    let _ = headers.set("X-Content-Type-Options", "nosniff");
    let _ = headers.set("Referrer-Policy", "same-origin");
    let _ = headers.set("Cache-Control", "no-store");
    let _ = headers.set("X-Robots-Tag", "noindex, nofollow");
    let _ = headers.set("Cross-Origin-Opener-Policy", "same-origin");
    if secure {
        let _ = headers.set(
            "Strict-Transport-Security",
            "max-age=31536000; includeSubDomains",
        );
    }
    let csp = match script_nonce {
        Some(n) => format!(
            "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; script-src 'nonce-{n}'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        ),
        None => "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'".to_string(),
    };
    let _ = headers.set("Content-Security-Policy", &csp);
    for c in cookies {
        let _ = headers.append("Set-Cookie", c);
    }
    Ok(resp)
}

fn query_param(req: &Request, key: &str) -> Option<String> {
    let url = req.url().ok()?;
    url.query_pairs()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
}

#[allow(clippy::too_many_arguments)]
async fn verify_upgrade_session_cookie_with_token(
    req: &Request,
    env: &Env,
    state: &AppState,
    encryption_key: &str,
    bot_token: Option<&str>,
    secure: bool,
    now: i64,
) -> Option<(secretmessage_core::UpgradeTokenClaims, String)> {
    let raw_cookie = req.headers().get("cookie").ok().flatten()?;
    let tok = extract_cookie(&raw_cookie, upgrade_session_cookie_name(secure))?;
    let signing_key = admin_signing_key(env, encryption_key);
    let claims = verify_upgrade_token(&signing_key, tok, now)?;
    if !is_team_allowed_for_state(env, state, &claims.team_id)
        || !resolve_is_admin(env, bot_token, &claims.user_id).await
    {
        return None;
    }
    Some((claims, tok.to_string()))
}

enum BodyReadError {
    TooLarge,
    ReadFailed,
}

async fn read_body_capped(
    req: &mut Request,
    max_bytes: usize,
) -> std::result::Result<Vec<u8>, BodyReadError> {
    if let Ok(Some(cl)) = req.headers().get("content-length") {
        if let Ok(parsed) = cl.trim().parse::<usize>() {
            if parsed > max_bytes {
                return Err(BodyReadError::TooLarge);
            }
        }
    }

    let mut stream = req.stream().map_err(|_| BodyReadError::ReadFailed)?;
    let mut buf = Vec::new();
    while let Some(chunk) = stream.next().await {
        let bytes = chunk.map_err(|_| BodyReadError::ReadFailed)?;
        if buf.len().saturating_add(bytes.len()) > max_bytes {
            return Err(BodyReadError::TooLarge);
        }
        buf.extend_from_slice(&bytes);
    }
    Ok(buf)
}

fn json_status(status: u16, value: &Value) -> Result<Response> {
    Ok(Response::from_json(value)?.with_status(status))
}

fn no_store_json_status(status: u16, value: &Value) -> Result<Response> {
    let mut resp = json_status(status, value)?;
    let _ = resp.headers_mut().set("Cache-Control", "no-store");
    let _ = resp.headers_mut().set("Referrer-Policy", "no-referrer");
    let _ = resp.headers_mut().set("X-Content-Type-Options", "nosniff");
    Ok(resp)
}

fn web_reveal_html_page(body: String, script_nonce: &str, secure: bool) -> Result<Response> {
    let mut resp = Response::from_html(body)?;
    let _ = resp.headers_mut().set("X-Content-Type-Options", "nosniff");
    let _ = resp.headers_mut().set("Referrer-Policy", "no-referrer");
    let _ = resp.headers_mut().set("Cache-Control", "no-store");
    let _ = resp.headers_mut().set("X-Robots-Tag", "noindex, nofollow");
    let _ = resp
        .headers_mut()
        .set("Cross-Origin-Opener-Policy", "same-origin");
    if secure {
        let _ = resp.headers_mut().set(
            "Strict-Transport-Security",
            "max-age=31536000; includeSubDomains",
        );
    }
    let _ = resp.headers_mut().set(
        "Content-Security-Policy",
        &format!(
            "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; script-src 'nonce-{script_nonce}'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
        ),
    );
    Ok(resp)
}

fn hex_encode_16(bytes: [u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(32);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn html_page(body: String, script_nonce: Option<&str>, secure: bool) -> Result<Response> {
    let mut resp = Response::from_html(body)?;
    let _ = resp.headers_mut().set("X-Content-Type-Options", "nosniff");
    let _ = resp.headers_mut().set("Referrer-Policy", "no-referrer");
    let _ = resp.headers_mut().set("Cache-Control", "no-store");
    let _ = resp.headers_mut().set("X-Robots-Tag", "noindex, nofollow");
    let _ = resp
        .headers_mut()
        .set("Cross-Origin-Opener-Policy", "same-origin");
    if secure {
        let _ = resp.headers_mut().set(
            "Strict-Transport-Security",
            "max-age=31536000; includeSubDomains",
        );
    }
    let csp = match script_nonce {
        Some(n) => format!(
            "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; script-src 'nonce-{n}'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
        ),
        None => "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'".to_string(),
    };
    let _ = resp.headers_mut().set("Content-Security-Policy", &csp);
    Ok(resp)
}

fn svg_asset(body: &str) -> Result<Response> {
    let mut resp = Response::ok(body)?;
    let _ = resp
        .headers_mut()
        .set("Content-Type", "image/svg+xml; charset=utf-8");
    let _ = resp
        .headers_mut()
        .set("Cache-Control", "public, max-age=86400");
    let _ = resp.headers_mut().set("X-Content-Type-Options", "nosniff");
    let _ = resp
        .headers_mut()
        .set("Content-Security-Policy", "default-src 'none'; sandbox");
    Ok(resp)
}

fn png_asset(bytes: &[u8], download_filename: Option<&str>) -> Result<Response> {
    let mut resp = Response::from_bytes(bytes.to_vec())?;
    let _ = resp.headers_mut().set("Content-Type", "image/png");
    let _ = resp
        .headers_mut()
        .set("Cache-Control", "public, max-age=86400");
    let _ = resp.headers_mut().set("X-Content-Type-Options", "nosniff");
    if let Some(name) = download_filename {
        let _ = resp.headers_mut().set(
            "Content-Disposition",
            &format!("attachment; filename=\"{name}\""),
        );
    }
    Ok(resp)
}

fn request_origin(req: &Request) -> String {
    match req.url() {
        Ok(url) => {
            let origin = url.origin().ascii_serialization();
            if origin == "null" {
                String::new()
            } else {
                origin
            }
        }
        Err(_) => String::new(),
    }
}

fn effective_origin(req: &Request, env: &Env) -> String {
    public_origin(env).unwrap_or_else(|| request_origin(req))
}

fn verify_request_signature(req: &Request, raw_body: &[u8], signing_secret: &str) -> bool {
    let ts = req
        .headers()
        .get("x-slack-request-timestamp")
        .ok()
        .flatten()
        .unwrap_or_default();
    let sig = req
        .headers()
        .get("x-slack-signature")
        .ok()
        .flatten()
        .unwrap_or_default();
    verify_slack_signature(signing_secret, &ts, &sig, raw_body, now_unix_secs()).is_ok()
}

fn is_team_allowed_for_state(env: &Env, state: &AppState, team_id: &str) -> bool {
    if let Some(expected) = allowed_team_id(env) {
        return team_id == expected;
    }
    if let Some(pinned) = state.team_id.as_deref().filter(|s| !s.is_empty()) {
        return team_id == pinned;
    }
    true
}

async fn check_team_allowed_strict(
    env: &Env,
    db: Option<&D1Database>,
    cached_state: Option<&AppState>,
    team_id: &str,
) -> bool {
    if let Some(expected) = allowed_team_id(env) {
        return team_id == expected;
    }
    if let Some(state) = cached_state {
        return is_team_allowed_for_state(env, state, team_id);
    }
    let state = load_app_state_safe(db).await;
    is_team_allowed_for_state(env, &state, team_id)
}

fn store_secret_params(
    plaintext: &str,
    pepper: &str,
) -> std::result::Result<(String, String, String), &'static str> {
    let id_rand = random_bytes::<SECRET_ID_RANDOM_LEN>().map_err(|_| "rng_failed")?;
    let nonce = random_bytes::<NONCE_LEN>().map_err(|_| "rng_failed")?;
    let secret_id = encode_secret_id(id_rand);
    let id_hash = hash_secret_id(&secret_id);
    let ciphertext =
        encrypt_v1(plaintext, &secret_id, pepper, nonce).map_err(|_| "encrypt_failed")?;
    Ok((secret_id, id_hash, ciphertext))
}

pub async fn handle_fetch(mut req: Request, env: Env, ctx: Context) -> Result<Response> {
    let method = req.method();
    let path = req.path();

    match (method, path.as_str()) {
        (Method::Get, "/") => handle_home(&req, &env).await,
        (Method::Get, "/setup") => handle_setup(&req, &env).await,
        (Method::Get, "/upgrade") => handle_upgrade_page(&req, &env).await,
        (Method::Post, "/upgrade/session") => handle_upgrade_session(&mut req, &env).await,
        (Method::Post, "/upgrade/sync-manifest") => {
            handle_upgrade_sync_manifest(&mut req, &env).await
        }
        (Method::Post, "/oauth/install") => handle_oauth_install(&mut req, &env).await,
        (Method::Get, "/oauth/callback") => handle_oauth_callback(&req, &env, &ctx).await,
        (Method::Get, "/health") => handle_health(&env).await,
        (Method::Get, "/logo.svg") => svg_asset(LOGO_SVG),
        (Method::Get, "/logo.png") => {
            let dl = if query_param(&req, "download").as_deref() == Some("1") {
                Some("secretmessage-icon.png")
            } else {
                None
            };
            png_asset(LOGO_PNG, dl)
        }
        (Method::Get, "/favicon.ico") => png_asset(LOGO_PNG, None),
        (Method::Get, "/s") => handle_web_reveal_page(&req).await,
        (Method::Get, p) if p.starts_with("/api/s/status/") => {
            let id_hash = &p["/api/s/status/".len()..];
            handle_web_secret_status(&req, &env, id_hash).await
        }
        (Method::Post, "/api/s/reveal") => handle_web_secret_reveal(&mut req, &env, &ctx).await,
        (Method::Post, "/slash") => handle_slash(&mut req, &env, &ctx).await,
        (Method::Post, "/interactive") => handle_interactive(&mut req, &env, &ctx).await,
        (Method::Post, "/events") => handle_events(&mut req, &env, &ctx).await,
        (Method::Post, "/api/v1/secrets") => handle_api_create_secret(&mut req, &env, &ctx).await,
        (Method::Delete, p) if p.starts_with("/api/v1/secrets/") => {
            let id_hash = &p["/api/v1/secrets/".len()..];
            handle_api_revoke_secret(&req, &env, &ctx, id_hash).await
        }
        _ => Response::error("Not Found", 404),
    }
}

struct HomeRefreshOptions<'a> {
    origin: &'a str,
    command: &'a str,
    is_admin: bool,
    admin_restricted: bool,
    doctor_flags: HomeDoctorFlags,
    live_auth_ok: Option<bool>,
    latest_release: Option<&'a str>,
    custom_icon_set: Option<bool>,
    status_banner: Option<&'a str>,
    upgrade_notice: Option<&'a UpgradeNotice>,
}

async fn handle_home(req: &Request, env: &Env) -> Result<Response> {
    let req_origin = request_origin(req);
    let display_origin = effective_origin(req, env);
    let secure = req_origin.starts_with("https://");
    let now = now_unix_secs();
    let command = slack_command(env);
    let db_opt = env.d1("DB").ok();
    let (d1_ok, mut state) = probe_db_and_app_state(db_opt.as_ref()).await;
    let base = load_base_secrets(env).ok();
    let mut resolved_token = base
        .as_ref()
        .and_then(|(_, key)| resolve_bot_token(env, key, &state));
    let resolved_tok_str = resolved_token.as_ref().map(|(tok, _)| tok.as_str());
    let admin_session = match base.as_ref() {
        Some((_, key)) => verify_upgrade_session_cookie_with_token(
            req,
            env,
            &state,
            key,
            resolved_tok_str,
            secure,
            now,
        )
        .await
        .is_some(),
        None => false,
    };
    let live_check = admin_session && query_param(req, "check").as_deref() == Some("1");
    if live_check
        && !enforce_rate_limit(
            env,
            PUBLIC_RATE_LIMITER_BINDING,
            format!("home_check:{}", client_ip_key(req)),
        )
        .await
    {
        log_warn("rate_limit_exceeded", json!({ "bucket": "home_check" }));
        return rate_limited_text();
    }

    let mut live_auth_ok = None;
    let mut custom_icon_set = None;
    let mut latest_release: Option<String> = None;
    if live_check {
        if let Some((ref tok, src)) = resolved_token.clone() {
            let mut active_tok = tok.clone();
            let first_res = auth_test(&active_tok).await;
            let auth_res = match first_res {
                Err(err) if is_token_disconnected_error(&err.code) => {
                    if let Some(fb) = fallback_static_bot_token(env, src, &active_tok) {
                        log_warn(
                            "oauth_bot_token_fallback_to_secret",
                            json!({ "code": err.code }),
                        );
                        active_tok = fb.clone();
                        let fb_res = auth_test(&active_tok).await;
                        if fb_res.is_ok() {
                            resolved_token = Some((fb, TokenSource::WorkerSecret));
                        }
                        fb_res
                    } else {
                        Err(err)
                    }
                }
                other => other,
            };
            match auth_res {
                Ok(res) => {
                    live_auth_ok = Some(true);
                    let mut discovered_app_id = None;
                    if let Some(ref bot_id) = res.bot_id {
                        if let Ok(info) = get_bot_info(&active_tok, bot_id).await {
                            custom_icon_set = info
                                .icon_url
                                .as_deref()
                                .and_then(classify_slack_bot_icon_url);
                            discovered_app_id = info.app_id;
                        }
                    }
                    if let Some(db) = db_opt.as_ref() {
                        maybe_sync_app_telemetry(
                            db,
                            &state,
                            discovered_app_id.as_deref(),
                            Some(&res.team_id),
                            res.oauth_scopes.as_deref(),
                            None,
                            None,
                            now,
                        )
                        .await;
                    }
                    if let Some(s) = res.oauth_scopes {
                        state.granted_scopes = Some(normalize_scopes_csv(&s));
                    }
                    if state.team_id.is_none() && !res.team_id.is_empty() {
                        state.team_id = Some(res.team_id);
                    }
                    if state.app_id.is_none() && discovered_app_id.is_some() {
                        state.app_id = discovered_app_id;
                    }
                }
                Err(err) => {
                    live_auth_ok = Some(false);
                    if let Some(db) = db_opt.as_ref() {
                        maybe_sync_app_telemetry(
                            db,
                            &state,
                            None,
                            None,
                            err.oauth_scopes.as_deref(),
                            None,
                            None,
                            now,
                        )
                        .await;
                    }
                    if let Some(s) = err.oauth_scopes {
                        state.granted_scopes = Some(normalize_scopes_csv(&s));
                    }
                }
            }
        }
        latest_release = fetch_latest_github_release_tag(APP_VERSION).await;
        if let (Some(tag), Some(db)) = (latest_release.as_ref(), db_opt.as_ref()) {
            let _ = save_latest_release_tag(db, tag, now).await;
        }
    } else if admin_session {
        latest_release = state.latest_release_tag.clone();
    }

    let has_d1_token = resolved_token
        .as_ref()
        .map(|(_, src)| *src == TokenSource::OAuthD1)
        .unwrap_or_else(|| state.bot_token_enc.is_some());
    let status = config_status_with_d1_token(env, has_d1_token);
    let evaluation = evaluate_upgrade(state.granted_scopes.as_deref(), state.home_tab_enabled);
    let manifest_sync_configured = state.config_refresh_token_enc.is_some()
        || slack_config_refresh_token_secret(env).is_some();
    let update_available = latest_release
        .as_deref()
        .map(|latest| is_newer_version(APP_VERSION, latest))
        .unwrap_or(false);

    let model = HomePageModel {
        origin: &display_origin,
        command: &command,
        version: APP_VERSION,
        status: &status,
        d1_ok,
        evaluation: &evaluation,
        home_tab_enabled: state.home_tab_enabled,
        events_verified: state.events_verified_at.is_some(),
        token_source: resolved_token.map(|(_, src)| src.as_str()),
        team_pinned: allowed_team_id(env).is_some(),
        admin_restricted: admin_user_ids_raw(env).is_some(),
        oauth_configured: oauth_configured(env),
        manifest_sync_configured,
        admin_session,
        weak_encryption_key: !encryption_key_is_strong(env),
        live_checked: live_check,
        live_auth_ok,
        latest_release: latest_release.as_deref(),
        update_available,
        custom_icon_set,
    };
    no_store_html_page(render_home_page(&model), None, &[], secure)
}

async fn handle_setup(req: &Request, env: &Env) -> Result<Response> {
    let secure = request_origin(req).starts_with("https://");
    let origin = effective_origin(req, env);
    let command = slack_command(env);
    let db_opt = env.d1("DB").ok();
    let (d1_ok, state) = probe_db_and_app_state(db_opt.as_ref()).await;
    let status = config_status_with_d1_token(env, state.bot_token_enc.is_some());
    let nonce_bytes = match random_bytes::<16>() {
        Ok(b) => b,
        Err(_) => return Response::error("Internal Server Error", 500),
    };
    let nonce = hex_encode_16(nonce_bytes);
    html_page(
        render_setup_page(
            &origin,
            &command,
            &status,
            d1_ok,
            state.events_verified_at.is_some(),
            &nonce,
            APP_VERSION,
        ),
        Some(&nonce),
        secure,
    )
}

async fn handle_health(env: &Env) -> Result<Response> {
    let db_opt = env.d1("DB").ok();
    let (d1_ok, state) = probe_db_and_app_state(db_opt.as_ref()).await;

    let base_ok = load_base_secrets(env).ok();
    let has_d1_token = base_ok
        .as_ref()
        .and_then(|(_, key)| resolve_bot_token(env, key, &state))
        .map(|(_, src)| src == TokenSource::OAuthD1)
        .unwrap_or(false);
    let status = config_status_with_d1_token(env, has_d1_token);
    let eval = evaluate_upgrade(state.granted_scopes.as_deref(), state.home_tab_enabled);

    let http_code = if d1_ok { 200 } else { 503 };
    no_store_json_status(
        http_code,
        &json!({
            "status": if d1_ok { "ok" } else { "degraded" },
            "version": APP_VERSION,
            "d1": if d1_ok { "ok" } else { "error" },
            "configured": status.configured,
            "events_verified": state.events_verified_at.is_some(),
            "upgrade_needed": eval.needs_upgrade(),
        }),
    )
}

async fn handle_upgrade_session(req: &mut Request, env: &Env) -> Result<Response> {
    if !enforce_rate_limit(
        env,
        PUBLIC_RATE_LIMITER_BINDING,
        format!("upgrade_session:{}", client_ip_key(req)),
    )
    .await
    {
        log_warn(
            "rate_limit_exceeded",
            json!({ "bucket": "upgrade_session" }),
        );
        return rate_limited_json();
    }

    let origin = request_origin(req);
    let secure = origin.starts_with("https://");
    let now = now_unix_secs();

    let sfs = req.headers().get("sec-fetch-site").ok().flatten();
    let hdr_origin = req.headers().get("origin").ok().flatten();
    if !is_same_origin_post(&origin, sfs.as_deref(), hdr_origin.as_deref()) {
        return no_store_json_status(403, &json!({ "ok": false, "error": "forbidden" }));
    }

    let raw_body = match read_body_capped(req, MAX_FORM_BODY_BYTES).await {
        Ok(b) => b,
        Err(BodyReadError::TooLarge) => {
            return no_store_json_status(
                413,
                &json!({ "ok": false, "error": "payload_too_large" }),
            );
        }
        Err(BodyReadError::ReadFailed) => {
            return no_store_json_status(400, &json!({ "ok": false, "error": "bad_request" }));
        }
    };

    #[derive(serde::Deserialize)]
    struct SessionRequest {
        token: String,
    }

    let parsed: SessionRequest = match serde_json::from_slice(&raw_body) {
        Ok(r) => r,
        Err(_) => {
            return no_store_json_status(400, &json!({ "ok": false, "error": "invalid_json" }));
        }
    };

    let (_, encryption_key) = match load_base_secrets(env) {
        Ok(b) => b,
        Err(_) => {
            return no_store_json_status(
                503,
                &json!({ "ok": false, "error": "service_unavailable" }),
            );
        }
    };

    let db_opt = env.d1("DB").ok();
    let state = load_app_state_safe(db_opt.as_ref()).await;
    let bot_tok = resolve_bot_token(env, &encryption_key, &state).map(|(t, _)| t);

    let signing_key = admin_signing_key(env, &encryption_key);
    let Some(claims) = verify_upgrade_handoff_token(&signing_key, parsed.token.trim(), now) else {
        return no_store_json_status(403, &json!({ "ok": false, "error": "invalid_link" }));
    };
    if !is_team_allowed_for_state(env, &state, &claims.team_id)
        || !resolve_is_admin(env, bot_tok.as_deref(), &claims.user_id).await
    {
        return no_store_json_status(403, &json!({ "ok": false, "error": "invalid_link" }));
    }

    let Some(session_tok) = sign_upgrade_token(&signing_key, &claims.team_id, &claims.user_id, now)
    else {
        return no_store_json_status(500, &json!({ "ok": false, "error": "session_failed" }));
    };

    let mut resp = no_store_json_status(200, &json!({ "ok": true }))?;
    let cookie = cookie_header(
        upgrade_session_cookie_name(secure),
        &session_tok,
        "/",
        UPGRADE_TOKEN_TTL_SECS,
        secure,
    );
    let _ = resp.headers_mut().append("Set-Cookie", &cookie);
    Ok(resp)
}

async fn handle_upgrade_page(req: &Request, env: &Env) -> Result<Response> {
    let req_origin = request_origin(req);
    let display_origin = effective_origin(req, env);
    let command = slack_command(env);
    let secure = req_origin.starts_with("https://");
    let now = now_unix_secs();

    if query_param(req, "t").is_some() {
        return redirect_with_cookies(302, "/upgrade?err=invalid_link", &[]);
    }

    let db_opt = env.d1("DB").ok();
    let mut state = load_app_state_safe(db_opt.as_ref()).await;
    let base = load_base_secrets(env).ok();

    let mut resolved = base
        .as_ref()
        .and_then(|(_, key)| resolve_bot_token(env, key, &state));
    let resolved_tok_str = resolved.as_ref().map(|(tok, _)| tok.as_str());

    let session = match base.as_ref() {
        Some((_, key)) => {
            verify_upgrade_session_cookie_with_token(
                req,
                env,
                &state,
                key,
                resolved_tok_str,
                secure,
                now,
            )
            .await
        }
        None => None,
    };
    let admin_session = session.is_some();
    let csrf_token = session.as_ref().and_then(|(_, raw_tok)| {
        base.as_ref().and_then(|(_, key)| {
            let signing_key = admin_signing_key(env, key);
            derive_upgrade_csrf_token(&signing_key, raw_tok)
        })
    });

    let force_refresh = query_param(req, "refresh").as_deref() == Some("1");
    let synced_ok = query_param(req, "synced").as_deref() == Some("1");
    let err_code = query_param(req, "err");

    let mut token_disconnected = resolved.is_none();

    if admin_session {
        if let Some((ref tok, src)) = resolved.clone() {
            if state.granted_scopes.is_none() || force_refresh {
                let first_res = auth_test(tok).await;
                let auth_res = match first_res {
                    Err(err) if is_token_disconnected_error(&err.code) => {
                        if let Some(fb) = fallback_static_bot_token(env, src, tok) {
                            log_warn(
                                "oauth_bot_token_fallback_to_secret",
                                json!({ "code": err.code }),
                            );
                            let fb_res = auth_test(&fb).await;
                            if fb_res.is_ok() {
                                resolved = Some((fb, TokenSource::WorkerSecret));
                            }
                            fb_res
                        } else {
                            Err(err)
                        }
                    }
                    other => other,
                };
                match auth_res {
                    Ok(res) => {
                        if let Some(db) = db_opt.as_ref() {
                            maybe_sync_app_telemetry(
                                db,
                                &state,
                                None,
                                Some(&res.team_id),
                                res.oauth_scopes.as_deref(),
                                None,
                                None,
                                now,
                            )
                            .await;
                        }
                        if let Some(s) = res.oauth_scopes {
                            state.granted_scopes = Some(normalize_scopes_csv(&s));
                        }
                        if state.team_id.is_none() && !res.team_id.is_empty() {
                            state.team_id = Some(res.team_id);
                        }
                        token_disconnected = false;
                    }
                    Err(err) => {
                        if is_token_disconnected_error(&err.code) {
                            token_disconnected = true;
                        }
                        if let Some(db) = db_opt.as_ref() {
                            maybe_sync_app_telemetry(
                                db,
                                &state,
                                None,
                                None,
                                err.oauth_scopes.as_deref(),
                                None,
                                None,
                                now,
                            )
                            .await;
                        }
                        if let Some(s) = err.oauth_scopes {
                            state.granted_scopes = Some(normalize_scopes_csv(&s));
                        }
                    }
                }
            }
        }
    }

    let granted_scopes = if admin_session {
        state
            .granted_scopes
            .as_deref()
            .map(parse_scopes_csv)
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let eval = evaluate_upgrade(state.granted_scopes.as_deref(), state.home_tab_enabled);
    let manifest_sync_configured = admin_session
        && (state.config_refresh_token_enc.is_some()
            || slack_config_refresh_token_secret(env).is_some());

    let nonce_bytes = match random_bytes::<16>() {
        Ok(b) => b,
        Err(_) => return Response::error("Internal Server Error", 500),
    };
    let nonce = hex_encode_16(nonce_bytes);
    let effective_team_id = if admin_session {
        allowed_team_id(env).or_else(|| state.team_id.clone())
    } else {
        None
    };
    let mut latest_release = if admin_session {
        state.latest_release_tag.clone()
    } else {
        None
    };
    if admin_session && (force_refresh || latest_release.is_none()) {
        if let Some(tag) = fetch_latest_github_release_tag(APP_VERSION).await {
            if let Some(db) = db_opt.as_ref() {
                let _ = save_latest_release_tag(db, &tag, now).await;
            }
            latest_release = Some(tag);
        }
    }
    let update_available = latest_release
        .as_deref()
        .map(|latest| is_newer_version(APP_VERSION, latest))
        .unwrap_or(false);

    let model = UpgradePageModel {
        origin: &display_origin,
        command: &command,
        version: APP_VERSION,
        team_id: effective_team_id.as_deref(),
        app_id: if admin_session {
            state.app_id.as_deref()
        } else {
            None
        },
        granted_scopes: &granted_scopes,
        evaluation: &eval,
        home_tab_enabled: state.home_tab_enabled,
        events_verified: state.events_verified_at.is_some(),
        token_source: if admin_session {
            resolved.map(|(_, s)| s.as_str())
        } else {
            None
        },
        token_disconnected: admin_session && token_disconnected,
        oauth_configured: admin_session && oauth_configured(env),
        manifest_sync_configured,
        admin_session,
        csrf_token: csrf_token.as_deref(),
        synced_ok,
        err_code: err_code.as_deref(),
        latest_release: latest_release.as_deref(),
        update_available,
    };
    no_store_html_page(
        render_upgrade_page(&model, &nonce),
        Some(&nonce),
        &[],
        secure,
    )
}

fn start_oauth_redirect(
    env: &Env,
    origin: &str,
    encryption_key: &str,
    state_row: &AppState,
    user_id: &str,
    now: i64,
    secure: bool,
) -> Result<Response> {
    let Some(client_id) = slack_client_id(env) else {
        return Response::error("OAuth not configured", 503);
    };
    if slack_client_secret(env).is_none() {
        return Response::error("OAuth not configured", 503);
    }

    let team_pin = allowed_team_id(env).or_else(|| state_row.team_id.clone());

    let nonce = match random_bytes::<16>() {
        Ok(n) => n,
        Err(_) => return Response::error("Internal Server Error", 500),
    };
    let signing_key = admin_signing_key(env, encryption_key);
    let Some(oauth_state) = sign_oauth_state(&signing_key, nonce, user_id, now) else {
        return Response::error("Internal Server Error", 500);
    };
    let cookies = vec![cookie_header(
        OAUTH_STATE_COOKIE,
        &oauth_state,
        "/oauth/callback",
        OAUTH_STATE_TTL_SECS,
        secure,
    )];

    let redirect_uri = format!("{}/oauth/callback", origin.trim_end_matches('/'));
    let authorize_url =
        build_oauth_authorize_url(&client_id, &redirect_uri, &oauth_state, team_pin.as_deref());
    redirect_with_cookies(303, &authorize_url, &cookies)
}

async fn handle_upgrade_sync_manifest(req: &mut Request, env: &Env) -> Result<Response> {
    if !enforce_rate_limit(
        env,
        PUBLIC_RATE_LIMITER_BINDING,
        format!("upgrade_sync:{}", client_ip_key(req)),
    )
    .await
    {
        log_warn("rate_limit_exceeded", json!({ "bucket": "upgrade_sync" }));
        return rate_limited_text();
    }

    let req_origin = request_origin(req);
    let public_url_origin = effective_origin(req, env);
    let secure = req_origin.starts_with("https://");
    let now = now_unix_secs();

    let (_, encryption_key) = match load_base_secrets(env) {
        Ok(b) => b,
        Err(_) => return Response::error("Service Unavailable", 503),
    };
    let db_opt = env.d1("DB").ok();
    let state = load_app_state_safe(db_opt.as_ref()).await;
    let bot_tok = resolve_bot_token(env, &encryption_key, &state).map(|(tok, _)| tok);
    let Some((claims, session_tok)) = verify_upgrade_session_cookie_with_token(
        req,
        env,
        &state,
        &encryption_key,
        bot_tok.as_deref(),
        secure,
        now,
    )
    .await
    else {
        log_warn(
            "sync_manifest_forbidden",
            json!({ "reason": "invalid_session" }),
        );
        return Response::error("Forbidden", 403);
    };

    let sfs = req.headers().get("sec-fetch-site").ok().flatten();
    let hdr_origin = req.headers().get("origin").ok().flatten();
    if !is_same_origin_post(&req_origin, sfs.as_deref(), hdr_origin.as_deref()) {
        log_warn(
            "sync_manifest_forbidden",
            json!({
                "reason": "origin_check_failed",
                "sec_fetch_site": sfs,
            }),
        );
        return Response::error("Forbidden", 403);
    }

    let raw_body = match read_body_capped(req, MAX_FORM_BODY_BYTES).await {
        Ok(b) => b,
        Err(BodyReadError::TooLarge) => return Response::error("Payload Too Large", 413),
        Err(BodyReadError::ReadFailed) => return Response::error("Bad Request", 400),
    };
    let body_str = std::str::from_utf8(&raw_body).unwrap_or_default();
    let csrf_token = parse_form_param(body_str, "csrf_token").unwrap_or_default();
    let signing_key = admin_signing_key(env, &encryption_key);
    if !verify_upgrade_csrf_token(&signing_key, &session_tok, &csrf_token) {
        log_warn(
            "sync_manifest_forbidden",
            json!({ "reason": "csrf_check_failed" }),
        );
        return Response::error("Forbidden", 403);
    }
    let next_target = parse_form_param(body_str, "next").unwrap_or_else(|| "stay".to_string());

    let Some(db) = db_opt else {
        return redirect_with_cookies(303, "/upgrade?err=db_error", &[]);
    };

    let Some(app_id) = state
        .app_id
        .as_deref()
        .filter(|id| is_valid_slack_app_id(id))
        .map(ToOwned::to_owned)
    else {
        return redirect_with_cookies(303, "/upgrade?err=missing_app_id", &[]);
    };

    let prev_refresh_enc = state.config_refresh_token_enc.clone();
    let secret_refresh_fallback = slack_config_refresh_token_secret(env);
    let mut used_d1_token: Option<String> = None;

    let initial_refresh = match prev_refresh_enc.as_deref() {
        Some(enc) => match decrypt_token_v1_with_fallback(
            env,
            enc,
            TOKEN_PURPOSE_SLACK_CONFIG_REFRESH,
            &encryption_key,
        ) {
            Ok(tok) => {
                used_d1_token = Some(tok.clone());
                Some(tok)
            }
            Err(err) => {
                log_error(
                    "config_refresh_decrypt_failed",
                    json!({ "error": err.to_string() }),
                );
                None
            }
        },
        None => None,
    };

    let rotated = match initial_refresh {
        Some(ref tok) => match rotate_config_token(tok).await {
            Ok(r) => r,
            Err(err) => {
                if let Some(ref fb) = secret_refresh_fallback {
                    if used_d1_token.as_deref() != Some(fb.as_str()) {
                        log_warn(
                            "config_refresh_fallback_to_secret",
                            json!({ "code": err.code }),
                        );
                        match rotate_config_token(fb).await {
                            Ok(r) => r,
                            Err(fb_err) => {
                                log_error(
                                    "config_token_rotate_failed",
                                    json!({ "code": fb_err.code, "status": fb_err.status }),
                                );
                                return redirect_with_cookies(
                                    303,
                                    "/upgrade?err=rotate_failed",
                                    &[],
                                );
                            }
                        }
                    } else {
                        log_error(
                            "config_token_rotate_failed",
                            json!({ "code": err.code, "status": err.status }),
                        );
                        return redirect_with_cookies(303, "/upgrade?err=rotate_failed", &[]);
                    }
                } else {
                    log_error(
                        "config_token_rotate_failed",
                        json!({ "code": err.code, "status": err.status }),
                    );
                    return redirect_with_cookies(303, "/upgrade?err=rotate_failed", &[]);
                }
            }
        },
        None => match secret_refresh_fallback {
            Some(ref fb) => {
                if prev_refresh_enc.is_some() {
                    log_warn("config_refresh_fallback_to_secret", json!({}));
                }
                match rotate_config_token(fb).await {
                    Ok(r) => r,
                    Err(err) => {
                        log_error(
                            "config_token_rotate_failed",
                            json!({ "code": err.code, "status": err.status }),
                        );
                        return redirect_with_cookies(303, "/upgrade?err=rotate_failed", &[]);
                    }
                }
            }
            None => {
                let code = if prev_refresh_enc.is_some() {
                    "rotate_failed"
                } else {
                    "sync_not_configured"
                };
                return redirect_with_cookies(303, &format!("/upgrade?err={code}"), &[]);
            }
        },
    };

    // Always persist the single-use rotated refresh token BEFORE updating the manifest.
    let nonce = match random_bytes::<NONCE_LEN>() {
        Ok(n) => n,
        Err(_) => return redirect_with_cookies(303, "/upgrade?err=rotate_failed", &[]),
    };
    let refresh_enc = match encrypt_token_v1(
        &rotated.refresh_token,
        TOKEN_PURPOSE_SLACK_CONFIG_REFRESH,
        &encryption_key,
        nonce,
    ) {
        Ok(c) => c,
        Err(err) => {
            log_error(
                "config_refresh_encrypt_failed",
                json!({ "error": err.to_string() }),
            );
            return redirect_with_cookies(303, "/upgrade?err=rotate_failed", &[]);
        }
    };
    match save_config_refresh_token(&db, prev_refresh_enc.as_deref(), &refresh_enc, now).await {
        Ok(true) => {}
        Ok(false) => {
            log_warn("config_refresh_cas_conflict", json!({}));
            return redirect_with_cookies(303, "/upgrade?err=rotate_conflict", &[]);
        }
        Err(err) => {
            log_error(
                "config_refresh_save_failed",
                json!({ "error": err.to_string() }),
            );
            return redirect_with_cookies(303, "/upgrade?err=db_error", &[]);
        }
    }

    let command = slack_command(env);
    let manifest_json =
        match serde_json::to_string(&render_slack_manifest_json(&public_url_origin, &command)) {
            Ok(j) => j,
            Err(_) => {
                return redirect_with_cookies(303, "/upgrade?err=manifest_update_failed", &[])
            }
        };

    if let Err(err) = update_app_manifest(&rotated.access_token, &app_id, &manifest_json).await {
        log_error(
            "manifest_update_failed",
            json!({ "code": err.code, "detail": err.detail }),
        );
        let code = if err.code == "invalid_manifest" {
            "invalid_manifest"
        } else {
            "manifest_update_failed"
        };
        return redirect_with_cookies(303, &format!("/upgrade?err={code}"), &[]);
    }

    if let Err(err) = record_manifest_synced(&db, now).await {
        log_warn(
            "record_manifest_synced_failed",
            json!({ "error": err.to_string() }),
        );
    }

    if next_target == "oauth" && oauth_configured(env) {
        return start_oauth_redirect(
            env,
            &public_url_origin,
            &encryption_key,
            &state,
            &claims.user_id,
            now,
            secure,
        );
    }
    redirect_with_cookies(303, "/upgrade?synced=1", &[])
}

async fn handle_oauth_install(req: &mut Request, env: &Env) -> Result<Response> {
    if !enforce_rate_limit(
        env,
        PUBLIC_RATE_LIMITER_BINDING,
        format!("oauth_install:{}", client_ip_key(req)),
    )
    .await
    {
        log_warn("rate_limit_exceeded", json!({ "bucket": "oauth_install" }));
        return rate_limited_text();
    }

    let req_origin = request_origin(req);
    let public_url_origin = effective_origin(req, env);
    let secure = req_origin.starts_with("https://");
    let now = now_unix_secs();

    let (_, encryption_key) = match load_base_secrets(env) {
        Ok(b) => b,
        Err(_) => return Response::error("Service Unavailable", 503),
    };

    let db_opt = env.d1("DB").ok();
    let state_row = load_app_state_safe(db_opt.as_ref()).await;
    let bot_tok = resolve_bot_token(env, &encryption_key, &state_row).map(|(tok, _)| tok);

    let Some((claims, session_tok)) = verify_upgrade_session_cookie_with_token(
        req,
        env,
        &state_row,
        &encryption_key,
        bot_tok.as_deref(),
        secure,
        now,
    )
    .await
    else {
        return Response::error("Forbidden", 403);
    };

    let sfs = req.headers().get("sec-fetch-site").ok().flatten();
    let hdr_origin = req.headers().get("origin").ok().flatten();
    if !is_same_origin_post(&req_origin, sfs.as_deref(), hdr_origin.as_deref()) {
        log_warn(
            "oauth_install_forbidden",
            json!({ "reason": "origin_check_failed", "sec_fetch_site": sfs }),
        );
        return Response::error("Forbidden", 403);
    }

    let raw_body = match read_body_capped(req, MAX_FORM_BODY_BYTES).await {
        Ok(b) => b,
        Err(BodyReadError::TooLarge) => return Response::error("Payload Too Large", 413),
        Err(BodyReadError::ReadFailed) => return Response::error("Bad Request", 400),
    };
    let body_str = std::str::from_utf8(&raw_body).unwrap_or_default();
    let csrf_token = parse_form_param(body_str, "csrf_token").unwrap_or_default();
    let signing_key = admin_signing_key(env, &encryption_key);
    if !verify_upgrade_csrf_token(&signing_key, &session_tok, &csrf_token) {
        log_warn(
            "oauth_install_forbidden",
            json!({ "reason": "csrf_check_failed" }),
        );
        return Response::error("Forbidden", 403);
    }

    start_oauth_redirect(
        env,
        &public_url_origin,
        &encryption_key,
        &state_row,
        &claims.user_id,
        now,
        secure,
    )
}

async fn handle_oauth_callback(req: &Request, env: &Env, ctx: &Context) -> Result<Response> {
    if !enforce_rate_limit(
        env,
        PUBLIC_RATE_LIMITER_BINDING,
        format!("oauth_callback:{}", client_ip_key(req)),
    )
    .await
    {
        log_warn("rate_limit_exceeded", json!({ "bucket": "oauth_callback" }));
        return rate_limited_text();
    }

    let req_origin = request_origin(req);
    let public_url_origin = effective_origin(req, env);
    let secure = req_origin.starts_with("https://");
    let now = now_unix_secs();
    let clear_state = vec![cookie_header(
        OAUTH_STATE_COOKIE,
        "",
        "/oauth/callback",
        0,
        secure,
    )];

    if let Some(err) = query_param(req, "error") {
        let msg = if err == "access_denied" {
            "Authorization was cancelled in Slack. No changes were made."
        } else {
            "Slack returned an error during authorization. No changes were made."
        };
        return no_store_html_page(
            render_oauth_result_page(false, "Reinstall cancelled", msg, &[], None, APP_VERSION),
            None,
            &clear_state,
            secure,
        );
    }

    let (_, encryption_key) = match load_base_secrets(env) {
        Ok(b) => b,
        Err(_) => return Response::error("Service Unavailable", 503),
    };
    let (Some(client_id), Some(client_secret)) = (slack_client_id(env), slack_client_secret(env))
    else {
        return Response::error("OAuth not configured", 503);
    };

    let code = query_param(req, "code").unwrap_or_default();
    let state_param = query_param(req, "state").unwrap_or_default();
    let cookie_state = req
        .headers()
        .get("cookie")
        .ok()
        .flatten()
        .and_then(|hdr| extract_cookie(&hdr, OAUTH_STATE_COOKIE).map(ToOwned::to_owned))
        .unwrap_or_default();

    let signing_key = admin_signing_key(env, &encryption_key);
    let Some(claims) = verify_oauth_state(&signing_key, &state_param, &cookie_state, now) else {
        let resp = no_store_html_page(
            render_oauth_result_page(
                false,
                "Invalid session",
                "The OAuth state cookie was missing, mismatched, or expired. Restart the reinstall from /secret in Slack.",
                &[],
                None,
                APP_VERSION,
            ),
            None,
            &clear_state,
            secure,
        )?;
        return Ok(resp.with_status(403));
    };
    if code.is_empty() {
        let resp = no_store_html_page(
            render_oauth_result_page(
                false,
                "Missing authorization code",
                "Slack did not include an authorization code. Please retry from /upgrade.",
                &[],
                None,
                APP_VERSION,
            ),
            None,
            &clear_state,
            secure,
        )?;
        return Ok(resp.with_status(400));
    }

    let redirect_uri = format!("{}/oauth/callback", public_url_origin.trim_end_matches('/'));
    let oauth_res =
        match exchange_oauth_v2_code(&client_id, &client_secret, &code, &redirect_uri).await {
            Ok(r) => r,
            Err(err) => {
                log_error(
                    "oauth_exchange_failed",
                    json!({ "code": err.code, "status": err.status }),
                );
                return no_store_html_page(
                    render_oauth_result_page(
                        false,
                        "Token exchange failed",
                        "Could not complete the Slack OAuth exchange. Please retry from /upgrade.",
                        &[],
                        None,
                        APP_VERSION,
                    ),
                    None,
                    &clear_state,
                    secure,
                );
            }
        };

    let db = match env.d1("DB") {
        Ok(d) => d,
        Err(_) => return Response::error("Database unavailable", 503),
    };
    let app_state = load_app_state_safe(Some(&db)).await;

    if !resolve_is_admin(env, Some(&oauth_res.access_token), &claims.user_id).await {
        log_warn("oauth_admin_denied", json!({ "user_id": claims.user_id }));
        let resp = no_store_html_page(
            render_oauth_result_page(
                false,
                "Admin permission required",
                "Your Slack account does not have admin permission to reinstall this app. No token was saved.",
                &[],
                None,
                APP_VERSION,
            ),
            None,
            &clear_state,
            secure,
        )?;
        return Ok(resp.with_status(403));
    }

    // Strict single-workspace & single-app pinning before persisting any token.
    let mut expected_team = allowed_team_id(env).or_else(|| app_state.team_id.clone());
    let static_tok = static_bot_token(env);
    if expected_team.is_none() {
        if let Some(ref st) = static_tok {
            if let Ok(res) = auth_test(st).await {
                if !res.team_id.is_empty() {
                    expected_team = Some(res.team_id);
                }
            }
        }
    }
    if let Some(ref expected) = expected_team {
        if oauth_res.team_id != *expected {
            log_warn(
                "oauth_team_mismatch",
                json!({ "team_id": oauth_res.team_id }),
            );
            let resp = no_store_html_page(
                render_oauth_result_page(
                    false,
                    "Wrong Slack workspace",
                    "This deployment is pinned to a different Slack workspace. No token was saved.",
                    &[],
                    None,
                    APP_VERSION,
                ),
                None,
                &clear_state,
                secure,
            )?;
            return Ok(resp.with_status(403));
        }
    } else if static_tok.is_some() {
        let resp = no_store_html_page(
            render_oauth_result_page(
                false,
                "Workspace verification required",
                "Set ALLOWED_TEAM_ID in Worker vars before reinstalling via OAuth so this instance cannot be reassigned to another workspace.",
                &[],
                None,
                APP_VERSION,
            ),
            None,
            &clear_state,
            secure,
        )?;
        return Ok(resp.with_status(403));
    }

    if let Some(ref expected_app) = app_state.app_id {
        if !expected_app.is_empty() && oauth_res.app_id != *expected_app {
            log_warn("oauth_app_mismatch", json!({ "app_id": oauth_res.app_id }));
            let resp = no_store_html_page(
                render_oauth_result_page(
                    false,
                    "Wrong Slack app",
                    "The authorized app ID does not match this deployment's Slack app. No token was saved.",
                    &[],
                    None,
                    APP_VERSION,
                ),
                None,
                &clear_state,
                secure,
            )?;
            return Ok(resp.with_status(403));
        }
    }

    let nonce = match random_bytes::<NONCE_LEN>() {
        Ok(n) => n,
        Err(_) => return Response::error("Internal Server Error", 500),
    };
    let bot_token_enc = match encrypt_token_v1(
        &oauth_res.access_token,
        TOKEN_PURPOSE_SLACK_BOT,
        &encryption_key,
        nonce,
    ) {
        Ok(ct) => ct,
        Err(err) => {
            log_error(
                "oauth_bot_token_encrypt_failed",
                json!({ "error": err.to_string() }),
            );
            return Response::error("Internal Server Error", 500);
        }
    };

    let norm_scopes = normalize_scopes_csv(&oauth_res.scope);
    let granted_list = parse_scopes_csv(&norm_scopes);
    let app_id_opt = if oauth_res.app_id.is_empty() {
        app_state.app_id.clone()
    } else {
        Some(oauth_res.app_id.clone())
    };
    if let Err(err) = save_oauth_bot_token(
        &db,
        app_id_opt.as_deref(),
        &oauth_res.team_id,
        &bot_token_enc,
        &norm_scopes,
        now,
    )
    .await
    {
        log_error(
            "oauth_bot_token_save_failed",
            json!({ "error": err.to_string() }),
        );
        return Response::error("Database unavailable", 503);
    }

    let mut updated_state = app_state.clone();
    updated_state.app_id = app_id_opt.clone();
    updated_state.team_id = Some(oauth_res.team_id.clone());
    updated_state.granted_scopes = Some(norm_scopes);

    if !claims.user_id.is_empty() {
        let new_token = oauth_res.access_token;
        let user_id = claims.user_id;
        let team_id = oauth_res.team_id;
        let command = slack_command(env);
        let admin_csv = admin_user_ids_raw(env);
        let doctor_flags = build_home_doctor_flags(env, &updated_state, Some("oauth_d1"));
        let origin_bg = public_url_origin;
        let key_bg = signing_key;
        ctx.wait_until(async move {
            let is_admin =
                resolve_is_admin_csv(admin_csv.as_deref(), Some(&new_token), &user_id).await;
            let admin_restricted = admin_csv.is_some();
            let notice = build_upgrade_notice_if_admin(
                &origin_bg,
                &key_bg,
                &updated_state,
                &team_id,
                &user_id,
                is_admin,
                now,
            );
            refresh_app_home(
                &db,
                &updated_state,
                &new_token,
                &user_id,
                HomeRefreshOptions {
                    origin: &origin_bg,
                    command: &command,
                    is_admin,
                    admin_restricted,
                    doctor_flags,
                    live_auth_ok: None,
                    latest_release: None,
                    custom_icon_set: None,
                    status_banner: Some(
                        ":white_check_mark: App reinstalled with updated permissions.",
                    ),
                    upgrade_notice: notice.as_ref(),
                },
            )
            .await;
        });
    }

    no_store_html_page(
        render_oauth_result_page(
            true,
            "App reinstalled!",
            "Your updated Slack bot token has been encrypted and saved. All features are ready to use immediately.",
            &granted_list,
            app_id_opt.as_deref(),
            APP_VERSION,
        ),
        None,
        &clear_state,
        secure,
    )
}

async fn refresh_app_home(
    db: &D1Database,
    state: &AppState,
    bot_token: &str,
    user_id: &str,
    opts: HomeRefreshOptions<'_>,
) {
    let prefs = match get_user_preferences(db, user_id).await {
        Ok(p) => p,
        Err(err) => {
            log_warn(
                "home_load_prefs_failed",
                json!({ "error": err.to_string() }),
            );
            UserPreferences::default()
        }
    };
    let now = now_unix_secs();
    let active_links = match list_user_active_web_secrets(db, user_id, now).await {
        Ok(links) => links,
        Err(err) => {
            log_warn(
                "home_list_web_links_failed",
                json!({ "error": err.to_string() }),
            );
            Vec::new()
        }
    };
    let api_tokens_list = if opts.is_admin {
        match list_active_api_tokens(db, MAX_UI_API_TOKENS, now).await {
            Ok(tokens) => tokens,
            Err(err) => {
                log_warn(
                    "home_list_api_tokens_failed",
                    json!({ "error": err.to_string() }),
                );
                Vec::new()
            }
        }
    } else {
        Vec::new()
    };
    let endpoint = api_secrets_endpoint(opts.origin);
    let api_tokens_opt = if opts.is_admin {
        Some(AppHomeApiTokens {
            tokens: &api_tokens_list,
            api_endpoint: &endpoint,
            admin_restricted: opts.admin_restricted,
        })
    } else {
        None
    };
    let doctor_summary = if opts.is_admin {
        let eval = evaluate_upgrade(state.granted_scopes.as_deref(), state.home_tab_enabled);
        let scopes_required = REQUIRED_BOT_SCOPES.len();
        let scopes_granted = if eval.scopes_known {
            scopes_required.saturating_sub(eval.missing_scopes.len())
        } else {
            0
        };
        let effective_latest_release = opts.latest_release.or(state.latest_release_tag.as_deref());
        let update_available = effective_latest_release
            .map(|latest| is_newer_version(APP_VERSION, latest))
            .unwrap_or(false);
        Some(AppHomeDoctorSummary {
            scopes_granted,
            scopes_required,
            missing_scopes: eval.missing_scopes,
            events_verified: state.events_verified_at.is_some(),
            home_tab_enabled: state.home_tab_enabled,
            token_source: opts.doctor_flags.token_source,
            team_pinned: opts.doctor_flags.team_pinned,
            admin_restricted: opts.doctor_flags.admin_restricted,
            oauth_configured: opts.doctor_flags.oauth_configured,
            manifest_sync_configured: opts.doctor_flags.manifest_sync_configured,
            live_auth_ok: opts.live_auth_ok,
            latest_release: effective_latest_release.map(ToOwned::to_owned),
            update_available,
            custom_icon_set: opts.custom_icon_set,
            logo_download_url: format!("{}/logo.png?download=1", opts.origin.trim_end_matches('/')),
            display_settings_url: slack_app_general_url(
                opts.doctor_flags
                    .pinned_team_id
                    .as_deref()
                    .or(state.team_id.as_deref()),
                state.app_id.as_deref(),
            ),
            weak_encryption_key: opts.doctor_flags.weak_encryption_key,
        })
    } else {
        None
    };
    let view = build_app_home_view(
        &prefs,
        &active_links,
        api_tokens_opt,
        doctor_summary.as_ref(),
        opts.command,
        opts.status_banner,
        opts.upgrade_notice,
        APP_VERSION,
    );
    match publish_home_view(bot_token, user_id, &view).await {
        Ok(oauth_scopes) => {
            maybe_sync_app_telemetry(
                db,
                state,
                None,
                None,
                oauth_scopes.as_deref(),
                Some(true),
                None,
                now,
            )
            .await;
        }
        Err(err) => {
            let home_enabled = if err.code == "not_enabled" {
                Some(false)
            } else {
                None
            };
            maybe_sync_app_telemetry(
                db,
                state,
                None,
                None,
                err.oauth_scopes.as_deref(),
                home_enabled,
                None,
                now,
            )
            .await;
            log_error("home_publish_failed", json!({ "error": err.to_string() }));
        }
    }
}

async fn handle_events(req: &mut Request, env: &Env, ctx: &Context) -> Result<Response> {
    let (signing_secret, encryption_key) = match load_base_secrets(env) {
        Ok(b) => b,
        Err(missing) => {
            log_warn("events_unconfigured", json!({ "missing": missing }));
            return json_status(
                503,
                &json!({
                    "error": "worker_unconfigured",
                    "missing_secrets": missing,
                }),
            );
        }
    };

    let raw_body = match read_body_capped(req, MAX_EVENTS_BODY_BYTES).await {
        Ok(b) => b,
        Err(BodyReadError::TooLarge) => return Response::error("Payload Too Large", 413),
        Err(BodyReadError::ReadFailed) => return Response::error("Bad Request", 400),
    };

    if !verify_request_signature(req, &raw_body, &signing_secret) {
        log_warn("events_invalid_signature", json!({}));
        return Response::error("Unauthorized", 401);
    }

    let body_str = match std::str::from_utf8(&raw_body) {
        Ok(s) => s,
        Err(_) => return Response::error("Bad Request", 400),
    };

    let envelope = match parse_slack_event(body_str) {
        Ok(e) => e,
        Err(_) => return Response::error("Bad Request", 400),
    };
    let now = now_unix_secs();
    let db_opt = env.d1("DB").ok();

    match envelope {
        SlackEventEnvelope::UrlVerification { challenge } => {
            if let Some(db) = db_opt {
                ctx.wait_until(async move {
                    if let Err(err) =
                        update_app_telemetry(&db, None, None, None, None, Some(now), now).await
                    {
                        log_warn(
                            "update_app_telemetry_failed",
                            json!({ "error": err.to_string() }),
                        );
                    }
                });
            }
            json_status(200, &json!({ "challenge": challenge }))
        }
        SlackEventEnvelope::EventCallback {
            team_id,
            api_app_id,
            event,
        } => {
            if !check_team_allowed_strict(env, db_opt.as_ref(), None, &team_id).await {
                log_warn("events_team_denied", json!({ "team_id": team_id }));
                return Response::error("Forbidden", 403);
            }
            let (bot_token, token_source, app_state) =
                match resolve_bot_context(env, db_opt.as_ref(), &encryption_key).await {
                    Ok(ctx_vals) => ctx_vals,
                    Err(missing) => {
                        log_warn("events_unconfigured", json!({ "missing": missing }));
                        return json_status(
                            503,
                            &json!({
                                "error": "worker_unconfigured",
                                "missing_secrets": missing,
                            }),
                        );
                    }
                };
            let doctor_flags =
                build_home_doctor_flags(env, &app_state, Some(token_source.as_str()));
            let origin = effective_origin(req, env);
            let signing_key = admin_signing_key(env, &encryption_key);
            let command = slack_command(env);
            let admin_csv = admin_user_ids_raw(env);
            let admin_restricted = admin_csv.is_some();
            let user_id_opt = event.user.filter(|s| !s.is_empty());
            let is_home_opened =
                event.event_type == "app_home_opened" && event.tab.as_deref() == Some("home");
            let mut effective_state = app_state.clone();
            if is_home_opened {
                effective_state.home_tab_enabled = Some(true);
            }

            if let Some(db) = db_opt {
                let state = app_state;
                let home_enabled_telemetry = if is_home_opened { Some(true) } else { None };
                ctx.wait_until(async move {
                    maybe_sync_app_telemetry(
                        &db,
                        &state,
                        api_app_id.as_deref(),
                        Some(&team_id),
                        None,
                        home_enabled_telemetry,
                        Some(now),
                        now,
                    )
                    .await;
                    if is_home_opened {
                        if let Some(user_id) = user_id_opt {
                            let is_admin = resolve_is_admin_csv(
                                admin_csv.as_deref(),
                                Some(&bot_token),
                                &user_id,
                            )
                            .await;
                            let notice = build_upgrade_notice_if_admin(
                                &origin,
                                &signing_key,
                                &effective_state,
                                &team_id,
                                &user_id,
                                is_admin,
                                now,
                            );
                            refresh_app_home(
                                &db,
                                &effective_state,
                                &bot_token,
                                &user_id,
                                HomeRefreshOptions {
                                    origin: &origin,
                                    command: &command,
                                    is_admin,
                                    admin_restricted,
                                    doctor_flags,
                                    live_auth_ok: None,
                                    latest_release: None,
                                    custom_icon_set: None,
                                    status_banner: None,
                                    upgrade_notice: notice.as_ref(),
                                },
                            )
                            .await;
                        }
                    }
                });
            }
            Response::empty()
        }
        SlackEventEnvelope::Ignored => Response::empty(),
    }
}

async fn handle_slash(req: &mut Request, env: &Env, ctx: &Context) -> Result<Response> {
    let (signing_secret, encryption_key) = match load_base_secrets(env) {
        Ok(b) => b,
        Err(missing) => {
            log_warn("slash_unconfigured", json!({ "missing": missing }));
            return json_status(
                503,
                &json!({
                    "error": "worker_unconfigured",
                    "missing_secrets": missing,
                }),
            );
        }
    };

    let raw_body = match read_body_capped(req, MAX_SLASH_BODY_BYTES).await {
        Ok(b) => b,
        Err(BodyReadError::TooLarge) => return Response::error("Payload Too Large", 413),
        Err(BodyReadError::ReadFailed) => return Response::error("Bad Request", 400),
    };

    if !verify_request_signature(req, &raw_body, &signing_secret) {
        log_warn("slash_invalid_signature", json!({}));
        return Response::error("Unauthorized", 401);
    }

    let body_str = match std::str::from_utf8(&raw_body) {
        Ok(s) => s,
        Err(_) => return Response::error("Bad Request", 400),
    };

    let cmd = match parse_slash_command(body_str) {
        Ok(c) => c,
        Err(_) => return Response::error("Bad Request", 400),
    };

    let db_opt = env.d1("DB").ok();
    if !check_team_allowed_strict(env, db_opt.as_ref(), None, &cmd.team_id).await {
        log_warn("slash_team_denied", json!({ "team_id": cmd.team_id }));
        return Response::error("Forbidden", 403);
    }

    let expected_command = slack_command(env);
    if cmd.command != expected_command {
        return Response::empty();
    }

    if validate_response_url(&cmd.response_url).is_err() {
        return Response::error("Bad Request", 400);
    }

    let (bot_token, token_source, app_state) =
        match resolve_bot_context(env, db_opt.as_ref(), &encryption_key).await {
            Ok(ctx_vals) => ctx_vals,
            Err(missing) => {
                log_warn("slash_unconfigured", json!({ "missing": missing }));
                return json_status(
                    503,
                    &json!({
                        "error": "worker_unconfigured",
                        "missing_secrets": missing,
                    }),
                );
            }
        };
    let doctor_flags = build_home_doctor_flags(env, &app_state, Some(token_source.as_str()));

    let prefs = match db_opt.as_ref() {
        Some(db) => match get_user_preferences(db, &cmd.user_id).await {
            Ok(p) => p,
            Err(err) => {
                log_warn(
                    "slash_load_prefs_failed",
                    json!({ "error": err.to_string() }),
                );
                UserPreferences::default()
            }
        },
        None => {
            log_warn("slash_db_binding_missing", json!({}));
            UserPreferences::default()
        }
    };

    let now = now_unix_secs();
    let origin = effective_origin(req, env);
    let admin_csv = admin_user_ids_raw(env);
    let admin_restricted = admin_csv.is_some();
    let prefill = if cmd.text.trim().is_empty() {
        None
    } else {
        Some(cmd.text.as_str())
    };
    let upgrade_notice = build_upgrade_notice_for_user(
        env,
        &origin,
        &encryption_key,
        Some(&bot_token),
        &app_state,
        &cmd.team_id,
        &cmd.user_id,
        now,
    )
    .await;
    let missing_dm_scopes = !has_dm_alert_scopes(app_state.granted_scopes.as_deref());

    if let Some(secret_text) = prefill.filter(|_| !prefs.always_open_modal) {
        if secret_text.chars().count() > MAX_SECRET_CHARS {
            return Response::from_json(&build_error_ephemeral(
                ":warning: Secret too long",
                "Secret messages are limited to 10,000 characters.",
            ));
        }

        let (is_web_link, notify_on_open) = match prefs.default_delivery.as_str() {
            DELIVERY_WEB_NOTIFY => (true, true),
            DELIVERY_WEB_SILENT => (true, false),
            _ => (false, false),
        };
        let delivery_mode = if is_web_link { "web" } else { "slack" };
        let expires_at = now + prefs.default_expiry_secs();

        let (secret_id, id_hash, ciphertext) =
            match store_secret_params(secret_text, &encryption_key) {
                Ok(v) => v,
                Err(reason) => {
                    log_error("slash_encrypt_failed", json!({ "reason": reason }));
                    return Response::from_json(&build_error_ephemeral(
                        ":x: Could not encrypt secret",
                        "Please try again.",
                    ));
                }
            };

        let Some(db) = db_opt else {
            log_error("slash_db_binding_missing", json!({}));
            return Response::from_json(&build_error_ephemeral(
                ":x: Database unavailable",
                "Please try again.",
            ));
        };

        if let Err(err) = insert_secret(
            &db,
            NewSecretRow {
                id_hash: &id_hash,
                ciphertext: &ciphertext,
                expires_at,
                created_at: now,
                delivery_mode,
                label: None,
                created_by_token_id: None,
                created_by_user_id: Some(&cmd.user_id),
                notify_on_open,
            },
        )
        .await
        {
            log_error(
                "slash_db_insert_failed",
                json!({ "error": err.to_string() }),
            );
            return Response::from_json(&build_error_ephemeral(
                ":x: Could not store secret",
                "Please try again.",
            ));
        }

        let response_payload = if is_web_link {
            let url = format!("{}/s#{secret_id}", origin.trim_end_matches('/'));
            let admin_upgrade_url = upgrade_notice.as_ref().map(|n| n.upgrade_url.as_str());
            build_web_link_ephemeral(
                &url,
                None,
                &id_hash,
                expires_at,
                notify_on_open,
                missing_dm_scopes,
                admin_upgrade_url,
            )
        } else {
            build_secret_envelope(&cmd.user_id, &cmd.user_name, None, &secret_id, expires_at)
        };
        let response_url = cmd.response_url;
        let user_id = cmd.user_id;
        let team_id = cmd.team_id;
        let api_app_id = cmd.api_app_id;
        let state = app_state;
        ctx.wait_until(async move {
            maybe_sync_app_telemetry(
                &db,
                &state,
                api_app_id.as_deref(),
                Some(&team_id),
                None,
                None,
                None,
                now,
            )
            .await;
            if let Err(err) = post_response_url(&response_url, &response_payload).await {
                log_error(
                    "slash_post_envelope_failed",
                    json!({ "error": err.to_string() }),
                );
                let _ = delete_secret_unconditional(&db, &id_hash).await;
                return;
            }
            if is_web_link {
                let is_admin =
                    resolve_is_admin_csv(admin_csv.as_deref(), Some(&bot_token), &user_id).await;
                refresh_app_home(
                    &db,
                    &state,
                    &bot_token,
                    &user_id,
                    HomeRefreshOptions {
                        origin: &origin,
                        command: &expected_command,
                        is_admin,
                        admin_restricted,
                        doctor_flags,
                        live_auth_ok: None,
                        latest_release: None,
                        custom_icon_set: None,
                        status_banner: None,
                        upgrade_notice: upgrade_notice.as_ref(),
                    },
                )
                .await;
            }
        });

        return Response::empty();
    }

    if prefill.map(|s| s.chars().count()).unwrap_or(0) > MAX_MODAL_INPUT_CHARS {
        return Response::from_json(&build_error_ephemeral(
            ":warning: Secret too long",
            "Slack's modal is limited to 3,000 characters (up to 10,000 via instant send or the REST API).",
        ));
    }

    let initial_expiry = prefs.default_modal_expiry(now);
    let modal = build_create_secret_modal(
        &cmd.response_url,
        initial_expiry,
        prefill,
        Some(prefs.normalized_expiry_preset()),
        &prefs.default_delivery,
        &prefs.short_summary(),
        upgrade_notice.as_ref(),
        0,
        0,
    );
    let mut modal_bot_token = bot_token;
    let mut modal_doctor_flags = doctor_flags;
    let open_res = match open_modal(&modal_bot_token, &cmd.trigger_id, &modal).await {
        Err(err) if is_token_disconnected_error(&err.code) => {
            if let Some(fb) = fallback_static_bot_token(env, token_source, &modal_bot_token) {
                log_warn(
                    "oauth_bot_token_fallback_to_secret",
                    json!({ "code": err.code }),
                );
                let fb_res = open_modal(&fb, &cmd.trigger_id, &modal).await;
                if fb_res.is_ok() {
                    modal_bot_token = fb;
                    modal_doctor_flags.token_source = Some("worker_secret");
                }
                fb_res
            } else {
                Err(err)
            }
        }
        other => other,
    };
    let bot_token = modal_bot_token;
    let doctor_flags = modal_doctor_flags;
    match open_res {
        Ok(oauth_scopes) => {
            if let Some(db) = db_opt {
                let state = app_state;
                let api_app_id = cmd.api_app_id;
                let team_id = cmd.team_id;
                let user_id = cmd.user_id;
                let should_probe_home =
                    state.home_tab_enabled.is_none() && state.events_verified_at.is_none();
                ctx.wait_until(async move {
                    maybe_sync_app_telemetry(
                        &db,
                        &state,
                        api_app_id.as_deref(),
                        Some(&team_id),
                        oauth_scopes.as_deref(),
                        None,
                        None,
                        now,
                    )
                    .await;
                    if should_probe_home && !user_id.is_empty() {
                        let is_admin =
                            resolve_is_admin_csv(admin_csv.as_deref(), Some(&bot_token), &user_id)
                                .await;
                        refresh_app_home(
                            &db,
                            &state,
                            &bot_token,
                            &user_id,
                            HomeRefreshOptions {
                                origin: &origin,
                                command: &expected_command,
                                is_admin,
                                admin_restricted,
                                doctor_flags,
                                live_auth_ok: None,
                                latest_release: None,
                                custom_icon_set: None,
                                status_banner: None,
                                upgrade_notice: upgrade_notice.as_ref(),
                            },
                        )
                        .await;
                    }
                });
            }
            Response::empty()
        }
        Err(err) => {
            log_error("open_modal_failed", json!({ "error": err.to_string() }));
            let disconnected = is_token_disconnected_error(&err.code);
            let reconnect_url = if disconnected {
                build_upgrade_url_if_admin(
                    env,
                    &origin,
                    &encryption_key,
                    Some(&bot_token),
                    &cmd.team_id,
                    &cmd.user_id,
                    now,
                )
                .await
            } else {
                None
            };
            if let Some(db) = db_opt {
                let state = app_state;
                let api_app_id = cmd.api_app_id;
                let team_id = cmd.team_id;
                ctx.wait_until(async move {
                    maybe_sync_app_telemetry(
                        &db,
                        &state,
                        api_app_id.as_deref(),
                        Some(&team_id),
                        err.oauth_scopes.as_deref(),
                        None,
                        None,
                        now,
                    )
                    .await;
                });
            }
            if disconnected {
                Response::from_json(&build_token_reconnect_ephemeral(reconnect_url.as_deref()))
            } else {
                Response::from_json(&build_error_ephemeral(
                    ":x: Could not open secret modal",
                    "Slack returned an error opening the modal. Please try again.",
                ))
            }
        }
    }
}

async fn handle_interactive(req: &mut Request, env: &Env, ctx: &Context) -> Result<Response> {
    let (signing_secret, encryption_key) = match load_base_secrets(env) {
        Ok(b) => b,
        Err(missing) => {
            log_warn("interactive_unconfigured", json!({ "missing": missing }));
            return json_status(
                503,
                &json!({
                    "error": "worker_unconfigured",
                    "missing_secrets": missing,
                }),
            );
        }
    };

    let raw_body = match read_body_capped(req, MAX_INTERACTIVE_BODY_BYTES).await {
        Ok(b) => b,
        Err(BodyReadError::TooLarge) => return Response::error("Payload Too Large", 413),
        Err(BodyReadError::ReadFailed) => return Response::error("Bad Request", 400),
    };

    if !verify_request_signature(req, &raw_body, &signing_secret) {
        log_warn("interactive_invalid_signature", json!({}));
        return Response::error("Unauthorized", 401);
    }

    let body_str = match std::str::from_utf8(&raw_body) {
        Ok(s) => s,
        Err(_) => return Response::error("Bad Request", 400),
    };

    let payload = match extract_interaction_payload(body_str) {
        Ok(p) => p,
        Err(_) => return Response::error("Bad Request", 400),
    };
    let origin = effective_origin(req, env);
    let db_opt = env.d1("DB").ok();
    let admin_csv = admin_user_ids_raw(env);
    let admin_restricted = admin_csv.is_some();

    match payload {
        InteractionPayload::ViewSubmission {
            team,
            user,
            api_app_id,
            view,
        } => {
            if !check_team_allowed_strict(env, db_opt.as_ref(), None, &team.id).await {
                log_warn("view_submission_team_denied", json!({ "team_id": team.id }));
                return Response::error("Forbidden", 403);
            }
            if view.callback_id == API_TOKEN_CREATED_MODAL_CALLBACK_ID {
                return Response::empty();
            }

            let now = now_unix_secs();

            if matches!(
                view.callback_id.as_str(),
                API_TOKENS_MODAL_CALLBACK_ID | CREATE_API_TOKEN_MODAL_CALLBACK_ID
            ) {
                let bot_ctx = resolve_bot_context(env, db_opt.as_ref(), &encryption_key)
                    .await
                    .ok();
                let is_admin = resolve_is_admin_csv(
                    admin_csv.as_deref(),
                    bot_ctx.as_ref().map(|(t, _, _)| t.as_str()),
                    &user.id,
                )
                .await;
                if !is_admin {
                    return Response::from_json(&build_modal_validation_errors(&[(
                        API_TOKEN_NAME_BLOCK_ID,
                        "Only workspace admins can create API tokens.",
                    )]));
                }
                let raw_name = view
                    .get_text_value(API_TOKEN_NAME_BLOCK_ID, API_TOKEN_NAME_ACTION_ID)
                    .unwrap_or_default();
                let name = match validate_api_token_name(&raw_name) {
                    Ok(n) => n,
                    Err(err) => {
                        let msg = err.to_string();
                        return Response::from_json(&build_modal_validation_errors(&[(
                            API_TOKEN_NAME_BLOCK_ID,
                            &msg,
                        )]));
                    }
                };
                let expires_at = match view
                    .get_selected_option_value(
                        API_TOKEN_EXPIRY_BLOCK_ID,
                        API_TOKEN_EXPIRY_ACTION_ID,
                    )
                    .as_deref()
                {
                    Some(API_TOKEN_EXPIRY_30D) => parse_api_token_expiry_days(30, now).ok(),
                    Some(API_TOKEN_EXPIRY_90D) => parse_api_token_expiry_days(90, now).ok(),
                    Some(API_TOKEN_EXPIRY_365D) => parse_api_token_expiry_days(365, now).ok(),
                    _ => None,
                };
                let raw_modes = view
                    .get_selected_option_value(API_TOKEN_MODES_BLOCK_ID, API_TOKEN_MODES_ACTION_ID);
                let allowed_modes = match raw_modes.as_deref() {
                    None | Some(API_TOKEN_MODES_ALL) => None,
                    Some(m) => match normalize_allowed_modes(Some(m)) {
                        Ok(v) => v,
                        Err(err) => {
                            let msg = err.to_string();
                            return Response::from_json(&build_modal_validation_errors(&[(
                                API_TOKEN_MODES_BLOCK_ID,
                                &msg,
                            )]));
                        }
                    },
                };
                let raw_targets =
                    view.get_text_value(API_TOKEN_TARGETS_BLOCK_ID, API_TOKEN_TARGETS_ACTION_ID);
                let allowed_targets = match normalize_allowed_targets(raw_targets.as_deref()) {
                    Ok(v) => v,
                    Err(err) => {
                        let msg = err.to_string();
                        return Response::from_json(&build_modal_validation_errors(&[(
                            API_TOKEN_TARGETS_BLOCK_ID,
                            &msg,
                        )]));
                    }
                };
                if allowed_modes.as_deref() == Some("link") && allowed_targets.is_some() {
                    return Response::from_json(&build_modal_validation_errors(&[(
                        API_TOKEN_TARGETS_BLOCK_ID,
                        "Allowed Slack targets cannot be combined with 'External one-time web links only'.",
                    )]));
                }
                let Some(db) = db_opt else {
                    log_error("api_token_create_db_binding_missing", json!({}));
                    return Response::from_json(&build_modal_validation_errors(&[(
                        API_TOKEN_NAME_BLOCK_ID,
                        "Database unavailable. Please try again.",
                    )]));
                };
                let (Ok(id_bytes), Ok(tok_bytes)) = (
                    random_bytes::<API_TOKEN_ID_RANDOM_LEN>(),
                    random_bytes::<API_TOKEN_RANDOM_LEN>(),
                ) else {
                    log_error("api_token_create_rng_failed", json!({}));
                    return Response::from_json(&build_modal_validation_errors(&[(
                        API_TOKEN_NAME_BLOCK_ID,
                        "Could not generate token. Please try again.",
                    )]));
                };
                let token_id = encode_api_token_id(id_bytes);
                let raw_token = encode_api_token(tok_bytes);
                let token_hash = hash_api_token(&raw_token);
                let token_prefix = api_token_prefix(&raw_token);

                if let Err(err) = insert_api_token(
                    &db,
                    NewApiTokenRow {
                        token_id: &token_id,
                        name: &name,
                        token_hash: &token_hash,
                        token_prefix: &token_prefix,
                        created_at: now,
                        created_by_user_id: Some(&user.id),
                        expires_at,
                        allowed_modes: allowed_modes.as_deref(),
                        allowed_targets: allowed_targets.as_deref(),
                    },
                )
                .await
                {
                    log_error(
                        "api_token_create_db_insert_failed",
                        json!({ "error": err.to_string() }),
                    );
                    return Response::from_json(&build_modal_validation_errors(&[(
                        API_TOKEN_NAME_BLOCK_ID,
                        "Could not save API token. Please try again.",
                    )]));
                }

                log_info(
                    "api_token_created",
                    json!({
                        "token_id": token_id,
                        "token_prefix": token_prefix,
                        "actor_user_id": user.id,
                        "expires_at": expires_at,
                        "has_mode_scope": allowed_modes.is_some(),
                        "has_target_scope": allowed_targets.is_some(),
                    }),
                );

                let endpoint = api_secrets_endpoint(&origin);
                let scope_summary = format_api_token_scope_summary(
                    allowed_modes.as_deref(),
                    allowed_targets.as_deref(),
                );
                let created_view = build_api_token_created_modal(
                    &token_id,
                    &name,
                    &raw_token,
                    &endpoint,
                    expires_at,
                    scope_summary.as_deref(),
                    allowed_modes.as_deref(),
                    allowed_targets.as_deref(),
                );

                if let Some((bot_token, token_source, state)) = bot_ctx {
                    let doctor_flags =
                        build_home_doctor_flags(env, &state, Some(token_source.as_str()));
                    let signing_key = admin_signing_key(env, &encryption_key);
                    let upgrade_notice = build_upgrade_notice_if_admin(
                        &origin,
                        &signing_key,
                        &state,
                        &team.id,
                        &user.id,
                        is_admin,
                        now,
                    );
                    let command = slack_command(env);
                    let user_id = user.id;
                    let team_id = team.id;
                    ctx.wait_until(async move {
                        maybe_sync_app_telemetry(
                            &db,
                            &state,
                            api_app_id.as_deref(),
                            Some(&team_id),
                            None,
                            None,
                            None,
                            now,
                        )
                        .await;
                        refresh_app_home(
                            &db,
                            &state,
                            &bot_token,
                            &user_id,
                            HomeRefreshOptions {
                                origin: &origin,
                                command: &command,
                                is_admin,
                                admin_restricted,
                                doctor_flags,
                                live_auth_ok: None,
                                latest_release: None,
                                custom_icon_set: None,
                                status_banner: Some(":key: API token created."),
                                upgrade_notice: upgrade_notice.as_ref(),
                            },
                        )
                        .await;
                    });
                }

                return Response::from_json(&build_modal_view_update_response(created_view));
            }

            let (bot_token, token_source, app_state) =
                match resolve_bot_context(env, db_opt.as_ref(), &encryption_key).await {
                    Ok(ctx_vals) => ctx_vals,
                    Err(missing) => {
                        log_warn("interactive_unconfigured", json!({ "missing": missing }));
                        return json_status(
                            503,
                            &json!({
                                "error": "worker_unconfigured",
                                "missing_secrets": missing,
                            }),
                        );
                    }
                };
            let doctor_flags =
                build_home_doctor_flags(env, &app_state, Some(token_source.as_str()));
            let upgrade_notice = build_upgrade_notice_for_user(
                env,
                &origin,
                &encryption_key,
                Some(&bot_token),
                &app_state,
                &team.id,
                &user.id,
                now,
            )
            .await;

            if view.callback_id == PREFERENCES_MODAL_CALLBACK_ID {
                let meta: PreferencesModalMetadata =
                    match serde_json::from_str(&view.private_metadata) {
                        Ok(m) => m,
                        Err(_) => return Response::error("Bad Request", 400),
                    };
                if validate_response_url(&meta.parent_response_url).is_err() {
                    return Response::error("Bad Request", 400);
                }

                let inline_mode = view
                    .get_selected_option_value(
                        PREF_INLINE_MODE_BLOCK_ID,
                        PREF_INLINE_MODE_ACTION_ID,
                    )
                    .unwrap_or_default();
                let default_expiry_preset = view
                    .get_selected_option_value(PREF_EXPIRY_BLOCK_ID, PREF_EXPIRY_ACTION_ID)
                    .unwrap_or_else(|| "7d".to_string());
                let default_delivery = view
                    .get_selected_option_value(PREF_DELIVERY_BLOCK_ID, PREF_DELIVERY_ACTION_ID)
                    .unwrap_or_else(|| DELIVERY_SLACK.to_string());

                let prefs = UserPreferences {
                    always_open_modal: inline_mode != INLINE_MODE_INSTANT,
                    default_expiry_preset,
                    default_delivery,
                }
                .sanitized();

                let Some(db) = db_opt else {
                    log_error("prefs_db_binding_missing", json!({}));
                    return Response::from_json(&build_modal_validation_errors(&[(
                        PREF_INLINE_MODE_BLOCK_ID,
                        "Database unavailable. Please try again.",
                    )]));
                };

                if let Err(err) = upsert_user_preferences(&db, &user.id, &prefs, now).await {
                    log_error("prefs_upsert_failed", json!({ "error": err.to_string() }));
                    return Response::from_json(&build_modal_validation_errors(&[(
                        PREF_INLINE_MODE_BLOCK_ID,
                        "Could not save preferences. Please try again.",
                    )]));
                }

                let next_expiry_rev = meta.parent_expiry_rev.wrapping_add(1);
                let next_delivery_rev = meta.parent_delivery_rev.wrapping_add(1);
                let next_expiry = prefs.default_modal_expiry(now);
                let updated_view = build_create_secret_modal(
                    &meta.parent_response_url,
                    next_expiry,
                    None,
                    Some(prefs.normalized_expiry_preset()),
                    &prefs.default_delivery,
                    &prefs.short_summary(),
                    upgrade_notice.as_ref(),
                    next_expiry_rev,
                    next_delivery_rev,
                );
                let state = app_state;
                let command = slack_command(env);
                let parent_view_id = meta.parent_view_id;
                let user_id = user.id;
                let team_id = team.id;
                ctx.wait_until(async move {
                    maybe_sync_app_telemetry(
                        &db,
                        &state,
                        api_app_id.as_deref(),
                        Some(&team_id),
                        None,
                        None,
                        None,
                        now,
                    )
                    .await;
                    if !parent_view_id.is_empty() {
                        if let Err(err) =
                            update_modal(&bot_token, &parent_view_id, None, &updated_view).await
                        {
                            log_error(
                                "prefs_parent_update_failed",
                                json!({ "error": err.to_string() }),
                            );
                        }
                    }
                    let is_admin =
                        resolve_is_admin_csv(admin_csv.as_deref(), Some(&bot_token), &user_id)
                            .await;
                    refresh_app_home(
                        &db,
                        &state,
                        &bot_token,
                        &user_id,
                        HomeRefreshOptions {
                            origin: &origin,
                            command: &command,
                            is_admin,
                            admin_restricted,
                            doctor_flags,
                            live_auth_ok: None,
                            latest_release: None,
                            custom_icon_set: None,
                            status_banner: Some(":white_check_mark: Preferences saved."),
                            upgrade_notice: upgrade_notice.as_ref(),
                        },
                    )
                    .await;
                });

                return Response::empty();
            }

            if view.callback_id != MODAL_CALLBACK_ID {
                return Response::empty();
            }

            let secret_text = view
                .get_text_value(SECRET_TEXT_BLOCK_ID, SECRET_TEXT_ACTION_ID)
                .unwrap_or_default();
            if secret_text.trim().is_empty() {
                return Response::from_json(&build_modal_validation_errors(&[(
                    SECRET_TEXT_BLOCK_ID,
                    "Please enter a secret message.",
                )]));
            }
            if secret_text.chars().count() > MAX_SECRET_CHARS {
                let msg = format!("Secret messages are limited to {MAX_SECRET_CHARS} characters.");
                return Response::from_json(&build_modal_validation_errors(&[(
                    SECRET_TEXT_BLOCK_ID,
                    &msg,
                )]));
            }

            let raw_label = view.get_text_value(SECRET_LABEL_BLOCK_ID, SECRET_LABEL_ACTION_ID);
            let label = match validate_label(raw_label) {
                Ok(l) => l,
                Err(err) => {
                    let msg = err.to_string();
                    return Response::from_json(&build_modal_validation_errors(&[(
                        SECRET_LABEL_BLOCK_ID,
                        &msg,
                    )]));
                }
            };

            let delivery = view
                .find_selected_option_by_prefix(DELIVERY_MODE_BLOCK_ID, DELIVERY_MODE_ACTION_ID)
                .unwrap_or_else(|| DELIVERY_SLACK.to_string());
            let (is_web_link, notify_on_open) = match delivery.as_str() {
                DELIVERY_WEB_NOTIFY => (true, true),
                DELIVERY_WEB_SILENT => (true, false),
                _ => (false, false),
            };
            let delivery_mode = if is_web_link { "web" } else { "slack" };

            let expires_at = match view.find_selected_date_time_by_prefix(
                EXPIRY_DATETIME_BLOCK_ID,
                EXPIRY_DATETIME_ACTION_ID,
            ) {
                Some((block_id, ts)) => match validate_expiry_timestamp(ts, now) {
                    Ok(valid) => valid,
                    Err(err) => {
                        let msg = err.to_string();
                        return Response::from_json(&build_modal_validation_errors(&[(
                            &block_id, &msg,
                        )]));
                    }
                },
                None => default_expiry(now),
            };

            let meta: ModalMetadata = match serde_json::from_str(&view.private_metadata) {
                Ok(m) => m,
                Err(_) => return Response::error("Bad Request", 400),
            };
            if validate_response_url(&meta.response_url).is_err() {
                return Response::error("Bad Request", 400);
            }

            let (secret_id, id_hash, ciphertext) =
                match store_secret_params(&secret_text, &encryption_key) {
                    Ok(v) => v,
                    Err(reason) => {
                        log_error("modal_encrypt_failed", json!({ "reason": reason }));
                        return Response::from_json(&build_modal_validation_errors(&[(
                            SECRET_TEXT_BLOCK_ID,
                            "Could not encrypt your secret. Please try again.",
                        )]));
                    }
                };

            let Some(db) = db_opt else {
                log_error("modal_db_binding_missing", json!({}));
                return Response::from_json(&build_modal_validation_errors(&[(
                    SECRET_TEXT_BLOCK_ID,
                    "Database unavailable. Please try again.",
                )]));
            };

            if let Err(err) = insert_secret(
                &db,
                NewSecretRow {
                    id_hash: &id_hash,
                    ciphertext: &ciphertext,
                    expires_at,
                    created_at: now,
                    delivery_mode,
                    label: label.as_deref(),
                    created_by_token_id: None,
                    created_by_user_id: Some(&user.id),
                    notify_on_open,
                },
            )
            .await
            {
                log_error(
                    "modal_db_insert_failed",
                    json!({ "error": err.to_string() }),
                );
                return Response::from_json(&build_modal_validation_errors(&[(
                    SECRET_TEXT_BLOCK_ID,
                    "Could not store your secret. Please try again.",
                )]));
            }

            let missing_dm_scopes = !has_dm_alert_scopes(app_state.granted_scopes.as_deref());
            let response_payload = if is_web_link {
                let url = format!("{}/s#{secret_id}", origin.trim_end_matches('/'));
                let admin_upgrade_url = upgrade_notice.as_ref().map(|n| n.upgrade_url.as_str());
                build_web_link_ephemeral(
                    &url,
                    label.as_deref(),
                    &id_hash,
                    expires_at,
                    notify_on_open,
                    missing_dm_scopes,
                    admin_upgrade_url,
                )
            } else {
                build_secret_envelope(
                    &user.id,
                    user.display_name(),
                    label.as_deref(),
                    &secret_id,
                    expires_at,
                )
            };
            let response_url = meta.response_url;
            let state = app_state;
            let command = slack_command(env);
            let user_id = user.id;
            let team_id = team.id;
            ctx.wait_until(async move {
                maybe_sync_app_telemetry(
                    &db,
                    &state,
                    api_app_id.as_deref(),
                    Some(&team_id),
                    None,
                    None,
                    None,
                    now,
                )
                .await;
                if let Err(err) = post_response_url(&response_url, &response_payload).await {
                    log_error(
                        "modal_post_envelope_failed",
                        json!({ "error": err.to_string() }),
                    );
                    let _ = delete_secret_unconditional(&db, &id_hash).await;
                    return;
                }
                if is_web_link {
                    let is_admin =
                        resolve_is_admin_csv(admin_csv.as_deref(), Some(&bot_token), &user_id)
                            .await;
                    refresh_app_home(
                        &db,
                        &state,
                        &bot_token,
                        &user_id,
                        HomeRefreshOptions {
                            origin: &origin,
                            command: &command,
                            is_admin,
                            admin_restricted,
                            doctor_flags,
                            live_auth_ok: None,
                            latest_release: None,
                            custom_icon_set: None,
                            status_banner: None,
                            upgrade_notice: upgrade_notice.as_ref(),
                        },
                    )
                    .await;
                }
            });

            Response::empty()
        }
        InteractionPayload::BlockActions {
            team,
            user,
            api_app_id,
            trigger_id,
            response_url,
            view,
            actions,
        } => {
            if !check_team_allowed_strict(env, db_opt.as_ref(), None, &team.id).await {
                log_warn("block_actions_team_denied", json!({ "team_id": team.id }));
                return Response::error("Forbidden", 403);
            }

            let Some(action) = actions.into_iter().next() else {
                return Response::empty();
            };

            if matches!(
                action.action_id.as_str(),
                ACTION_OPEN_UPGRADE_URL | ACTION_OPEN_LOGO_DOWNLOAD | ACTION_OPEN_APP_SETTINGS
            ) {
                return Response::empty();
            }

            let now = now_unix_secs();

            // Zero-state fast paths: avoid reading `app_state` or resolving bot tokens.
            match action.action_id.as_str() {
                ACTION_DELETE_EPHEMERAL => {
                    let Some(response_url) = response_url else {
                        return Response::empty();
                    };
                    if validate_response_url(&response_url).is_err() {
                        return Response::error("Bad Request", 400);
                    }
                    ctx.wait_until(async move {
                        if let Err(err) =
                            post_response_url(&response_url, &build_delete_original()).await
                        {
                            log_error(
                                "delete_ephemeral_failed",
                                json!({ "error": err.to_string() }),
                            );
                        }
                    });
                    return Response::empty();
                }
                ACTION_READ_SECRET => {
                    let Some(response_url) = response_url else {
                        return Response::empty();
                    };
                    if validate_response_url(&response_url).is_err() {
                        return Response::error("Bad Request", 400);
                    }
                    let mut should_delete_original = true;
                    let mut followup = match action.value.filter(|s| !s.is_empty()) {
                        None => build_error_ephemeral(
                            ":question: Secret not found",
                            "This secret has already been retrieved or has expired.",
                        ),
                        Some(secret_id) => {
                            let id_hash = hash_secret_id(&secret_id);
                            match db_opt {
                                None => {
                                    should_delete_original = false;
                                    log_error("read_db_binding_missing", json!({}));
                                    build_error_ephemeral(
                                        ":x: Sorry, an error occurred",
                                        "Could not access storage.",
                                    )
                                }
                                Some(db) => match take_secret_atomic(&db, &id_hash, "slack").await {
                                    Err(err) => {
                                        should_delete_original = false;
                                        log_error(
                                            "read_db_delete_failed",
                                            json!({ "error": err.to_string() }),
                                        );
                                        build_error_ephemeral(
                                            ":x: Sorry, an error occurred",
                                            "An error occurred attempting to retrieve the secret.",
                                        )
                                    }
                                    Ok(None) => build_error_ephemeral(
                                        ":question: Secret not found",
                                        "This secret has already been retrieved or has expired.",
                                    ),
                                    Ok(Some(row)) if row.expires_at <= now => {
                                        build_error_ephemeral(
                                            ":hourglass: Secret expired",
                                            "This secret has expired and was deleted.",
                                        )
                                    }
                                    Ok(Some(row)) => {
                                        match decrypt_v1_with_fallback(
                                            env,
                                            &row.ciphertext,
                                            &secret_id,
                                            &encryption_key,
                                        ) {
                                            Ok(plaintext) => {
                                                build_revealed_secret_ephemeral(&plaintext)
                                            }
                                            Err(err) => {
                                                log_error(
                                                    "read_decrypt_failed",
                                                    json!({ "error": err.to_string() }),
                                                );
                                                build_error_ephemeral(
                                                    ":x: Sorry, an error occurred",
                                                    "Could not decrypt this secret.",
                                                )
                                            }
                                        }
                                    }
                                },
                            }
                        }
                    };

                    // Never overwrite the public channel envelope with a private reveal or error.
                    followup["replace_original"] = json!(false);

                    ctx.wait_until(async move {
                        if let Err(err) = post_response_url(&response_url, &followup).await {
                            log_error(
                                "read_post_reveal_failed",
                                json!({ "error": err.to_string() }),
                            );
                        }
                        if should_delete_original {
                            if let Err(err) =
                                post_response_url(&response_url, &build_delete_original()).await
                            {
                                log_error(
                                    "read_delete_original_failed",
                                    json!({ "error": err.to_string() }),
                                );
                            }
                        }
                    });
                    return Response::empty();
                }
                ACTION_REVOKE_SECRET => {
                    let Some(response_url) = response_url else {
                        return Response::empty();
                    };
                    if validate_response_url(&response_url).is_err() {
                        return Response::error("Bad Request", 400);
                    }
                    let id_hash = action.value.unwrap_or_default();
                    let revoked = if !is_valid_id_hash(&id_hash) {
                        false
                    } else {
                        match db_opt {
                            None => {
                                log_error("revoke_db_binding_missing", json!({}));
                                false
                            }
                            Some(db) => {
                                match delete_secret_by_user(&db, &id_hash, &user.id).await {
                                    Ok(deleted) => deleted,
                                    Err(err) => {
                                        log_error(
                                            "revoke_db_delete_failed",
                                            json!({ "error": err.to_string() }),
                                        );
                                        false
                                    }
                                }
                            }
                        }
                    };
                    let payload = build_revoked_ephemeral(revoked);
                    ctx.wait_until(async move {
                        if let Err(err) = post_response_url(&response_url, &payload).await {
                            log_error(
                                "revoke_ephemeral_update_failed",
                                json!({ "error": err.to_string() }),
                            );
                        }
                    });
                    return Response::empty();
                }
                _ => {}
            }

            let (bot_token, token_source, app_state) =
                match resolve_bot_context(env, db_opt.as_ref(), &encryption_key).await {
                    Ok(ctx_vals) => ctx_vals,
                    Err(missing) => {
                        log_warn("interactive_unconfigured", json!({ "missing": missing }));
                        return json_status(
                            503,
                            &json!({
                                "error": "worker_unconfigured",
                                "missing_secrets": missing,
                            }),
                        );
                    }
                };
            let doctor_flags =
                build_home_doctor_flags(env, &app_state, Some(token_source.as_str()));
            let upgrade_notice = build_upgrade_notice_for_user(
                env,
                &origin,
                &encryption_key,
                Some(&bot_token),
                &app_state,
                &team.id,
                &user.id,
                now,
            )
            .await;

            if action.action_id == ACTION_OPEN_PREFERENCES {
                let Some(trigger_id) = trigger_id.filter(|s| !s.is_empty()) else {
                    return Response::empty();
                };
                let Some(view) = view else {
                    return Response::empty();
                };
                let Some(view_id) = view.id.filter(|s| !s.is_empty()) else {
                    return Response::empty();
                };
                let meta: ModalMetadata = match serde_json::from_str(&view.private_metadata) {
                    Ok(m) => m,
                    Err(_) => return Response::empty(),
                };
                if validate_response_url(&meta.response_url).is_err() {
                    return Response::empty();
                }

                let is_admin =
                    resolve_is_admin_csv(admin_csv.as_deref(), Some(&bot_token), &user.id).await;
                let prefs = match db_opt.as_ref() {
                    Some(db) => match get_user_preferences(db, &user.id).await {
                        Ok(p) => p,
                        Err(err) => {
                            log_warn(
                                "open_prefs_load_failed",
                                json!({ "error": err.to_string() }),
                            );
                            UserPreferences::default()
                        }
                    },
                    None => UserPreferences::default(),
                };
                let pref_meta = PreferencesModalMetadata {
                    parent_view_id: view_id,
                    parent_response_url: meta.response_url,
                    parent_expiry_rev: meta.expiry_rev,
                    parent_delivery_rev: meta.delivery_rev,
                };
                let modal =
                    build_preferences_modal(&prefs, &pref_meta, upgrade_notice.as_ref(), is_admin);
                if let Err(err) = push_modal(&bot_token, &trigger_id, &modal).await {
                    log_error("push_modal_failed", json!({ "error": err.to_string() }));
                }
                return Response::empty();
            }

            if action.action_id == ACTION_OPEN_API_TOKENS_MODAL {
                let is_admin =
                    resolve_is_admin_csv(admin_csv.as_deref(), Some(&bot_token), &user.id).await;
                if !is_admin {
                    return Response::empty();
                }
                let Some(trigger_id) = trigger_id.filter(|s| !s.is_empty()) else {
                    return Response::empty();
                };
                let tokens = match db_opt.as_ref() {
                    Some(db) => match list_active_api_tokens(db, MAX_UI_API_TOKENS, now).await {
                        Ok(t) => t,
                        Err(err) => {
                            log_warn(
                                "open_api_tokens_load_failed",
                                json!({ "error": err.to_string() }),
                            );
                            Vec::new()
                        }
                    },
                    None => Vec::new(),
                };
                let endpoint = api_secrets_endpoint(&origin);
                let modal = build_api_tokens_modal(&tokens, &endpoint, admin_restricted, None);
                if let Err(err) = push_modal(&bot_token, &trigger_id, &modal).await {
                    log_error(
                        "push_api_tokens_modal_failed",
                        json!({ "error": err.to_string() }),
                    );
                }
                return Response::empty();
            }

            if action.action_id == ACTION_OPEN_CREATE_API_TOKEN_MODAL {
                let is_admin =
                    resolve_is_admin_csv(admin_csv.as_deref(), Some(&bot_token), &user.id).await;
                if !is_admin {
                    return Response::empty();
                }
                let Some(trigger_id) = trigger_id.filter(|s| !s.is_empty()) else {
                    return Response::empty();
                };
                let endpoint = api_secrets_endpoint(&origin);
                let modal = build_create_api_token_modal(&endpoint);
                if let Err(err) = open_modal(&bot_token, &trigger_id, &modal).await {
                    log_error(
                        "open_create_api_token_modal_failed",
                        json!({ "error": err.to_string() }),
                    );
                }
                return Response::empty();
            }

            if action.action_id == ACTION_OPEN_API_DOCS_MODAL {
                let is_admin =
                    resolve_is_admin_csv(admin_csv.as_deref(), Some(&bot_token), &user.id).await;
                if !is_admin {
                    return Response::empty();
                }
                let Some(trigger_id) = trigger_id.filter(|s| !s.is_empty()) else {
                    return Response::empty();
                };
                let modal = build_api_docs_modal(&api_secrets_endpoint(&origin));
                let res = if action.value.as_deref() == Some("push") {
                    push_modal(&bot_token, &trigger_id, &modal)
                        .await
                        .map_err(|err| err.to_string())
                } else {
                    open_modal(&bot_token, &trigger_id, &modal)
                        .await
                        .map(|_| ())
                        .map_err(|err| err.to_string())
                };
                if let Err(err) = res {
                    log_error("open_api_docs_modal_failed", json!({ "error": err }));
                }
                return Response::empty();
            }

            if action.action_id == ACTION_OPEN_UPGRADE_GUIDE_MODAL {
                let is_admin =
                    resolve_is_admin_csv(admin_csv.as_deref(), Some(&bot_token), &user.id).await;
                if !is_admin {
                    return Response::empty();
                }
                let Some(trigger_id) = trigger_id.filter(|s| !s.is_empty()) else {
                    return Response::empty();
                };
                let latest_tag = action
                    .value
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
                    .or_else(|| app_state.latest_release_tag.clone());
                let modal = build_upgrade_guide_modal(APP_VERSION, latest_tag.as_deref());
                if let Err(err) = open_modal(&bot_token, &trigger_id, &modal).await {
                    log_error(
                        "open_upgrade_guide_modal_failed",
                        json!({ "error": err.to_string() }),
                    );
                }
                return Response::empty();
            }

            if action.action_id == ACTION_HOME_REVOKE_API_TOKEN {
                let is_admin =
                    resolve_is_admin_csv(admin_csv.as_deref(), Some(&bot_token), &user.id).await;
                if !is_admin {
                    return Response::empty();
                }
                let token_id = action.value.unwrap_or_default();
                let Some(db) = db_opt else {
                    log_error("home_revoke_token_db_binding_missing", json!({}));
                    return Response::empty();
                };
                let revoked = if !is_valid_api_token_id(&token_id) {
                    false
                } else {
                    match revoke_api_token_by_id(&db, &token_id, now, Some(&user.id)).await {
                        Ok(updated) => updated,
                        Err(err) => {
                            log_error(
                                "home_revoke_token_db_failed",
                                json!({ "error": err.to_string() }),
                            );
                            false
                        }
                    }
                };
                if revoked {
                    log_info(
                        "api_token_revoked",
                        json!({
                            "token_id": token_id,
                            "actor_user_id": user.id,
                        }),
                    );
                }
                let banner = if revoked {
                    ":wastebasket: API token revoked."
                } else {
                    ":question: API token was already revoked."
                };
                let state = app_state;
                let command = slack_command(env);
                let user_id = user.id;
                let team_id = team.id;
                ctx.wait_until(async move {
                    maybe_sync_app_telemetry(
                        &db,
                        &state,
                        api_app_id.as_deref(),
                        Some(&team_id),
                        None,
                        None,
                        None,
                        now,
                    )
                    .await;
                    refresh_app_home(
                        &db,
                        &state,
                        &bot_token,
                        &user_id,
                        HomeRefreshOptions {
                            origin: &origin,
                            command: &command,
                            is_admin,
                            admin_restricted,
                            doctor_flags,
                            live_auth_ok: None,
                            latest_release: None,
                            custom_icon_set: None,
                            status_banner: Some(banner),
                            upgrade_notice: upgrade_notice.as_ref(),
                        },
                    )
                    .await;
                });
                return Response::empty();
            }

            if action.action_id == ACTION_MODAL_REVOKE_API_TOKEN {
                let is_admin =
                    resolve_is_admin_csv(admin_csv.as_deref(), Some(&bot_token), &user.id).await;
                if !is_admin {
                    return Response::empty();
                }
                let token_id = action.value.unwrap_or_default();
                let Some(db) = db_opt else {
                    log_error("modal_revoke_token_db_binding_missing", json!({}));
                    return Response::empty();
                };
                let revoked = if !is_valid_api_token_id(&token_id) {
                    false
                } else {
                    match revoke_api_token_by_id(&db, &token_id, now, Some(&user.id)).await {
                        Ok(updated) => updated,
                        Err(err) => {
                            log_error(
                                "modal_revoke_token_db_failed",
                                json!({ "error": err.to_string() }),
                            );
                            false
                        }
                    }
                };
                if revoked {
                    log_info(
                        "api_token_revoked",
                        json!({
                            "token_id": token_id,
                            "actor_user_id": user.id,
                        }),
                    );
                }
                let banner = if revoked {
                    ":wastebasket: API token revoked."
                } else {
                    ":question: API token was already revoked."
                };
                let view_id_opt = view
                    .as_ref()
                    .and_then(|v| v.id.clone())
                    .filter(|s| !s.is_empty());
                let view_hash_opt = view.and_then(|v| v.hash);
                let state = app_state;
                let command = slack_command(env);
                let user_id = user.id;
                let team_id = team.id;
                ctx.wait_until(async move {
                    maybe_sync_app_telemetry(
                        &db,
                        &state,
                        api_app_id.as_deref(),
                        Some(&team_id),
                        None,
                        None,
                        None,
                        now,
                    )
                    .await;
                    if let Some(view_id) = view_id_opt {
                        let tokens = match list_active_api_tokens(&db, MAX_UI_API_TOKENS, now).await
                        {
                            Ok(t) => t,
                            Err(err) => {
                                log_warn(
                                    "modal_revoke_tokens_reload_failed",
                                    json!({ "error": err.to_string() }),
                                );
                                Vec::new()
                            }
                        };
                        let endpoint = api_secrets_endpoint(&origin);
                        let updated_modal = build_api_tokens_modal(
                            &tokens,
                            &endpoint,
                            admin_restricted,
                            Some(banner),
                        );
                        if let Err(err) = update_modal(
                            &bot_token,
                            &view_id,
                            view_hash_opt.as_deref(),
                            &updated_modal,
                        )
                        .await
                        {
                            log_error(
                                "modal_revoke_tokens_update_failed",
                                json!({ "error": err.to_string() }),
                            );
                        }
                    }
                    refresh_app_home(
                        &db,
                        &state,
                        &bot_token,
                        &user_id,
                        HomeRefreshOptions {
                            origin: &origin,
                            command: &command,
                            is_admin,
                            admin_restricted,
                            doctor_flags,
                            live_auth_ok: None,
                            latest_release: None,
                            custom_icon_set: None,
                            status_banner: Some(banner),
                            upgrade_notice: upgrade_notice.as_ref(),
                        },
                    )
                    .await;
                });
                return Response::empty();
            }

            if matches!(
                action.action_id.as_str(),
                ACTION_HOME_PREF_INLINE_MODE | ACTION_HOME_PREF_EXPIRY | ACTION_HOME_PREF_DELIVERY
            ) {
                let Some(selected) = action.selected_option.map(|o| o.value) else {
                    return Response::empty();
                };
                let Some(db) = db_opt else {
                    log_error("home_pref_db_binding_missing", json!({}));
                    return Response::empty();
                };
                let mut prefs = match get_user_preferences(&db, &user.id).await {
                    Ok(p) => p,
                    Err(err) => {
                        log_warn("home_pref_load_failed", json!({ "error": err.to_string() }));
                        UserPreferences::default()
                    }
                };
                match action.action_id.as_str() {
                    ACTION_HOME_PREF_INLINE_MODE => {
                        prefs.always_open_modal = selected != INLINE_MODE_INSTANT;
                    }
                    ACTION_HOME_PREF_EXPIRY => {
                        prefs.default_expiry_preset = selected;
                    }
                    ACTION_HOME_PREF_DELIVERY => {
                        prefs.default_delivery = selected;
                    }
                    _ => {}
                }
                let clean = prefs.sanitized();
                if let Err(err) = upsert_user_preferences(&db, &user.id, &clean, now).await {
                    log_error(
                        "home_pref_upsert_failed",
                        json!({ "error": err.to_string() }),
                    );
                    return Response::empty();
                }

                let state = app_state;
                let command = slack_command(env);
                let user_id = user.id;
                let team_id = team.id;
                ctx.wait_until(async move {
                    maybe_sync_app_telemetry(
                        &db,
                        &state,
                        api_app_id.as_deref(),
                        Some(&team_id),
                        None,
                        None,
                        None,
                        now,
                    )
                    .await;
                    let is_admin =
                        resolve_is_admin_csv(admin_csv.as_deref(), Some(&bot_token), &user_id)
                            .await;
                    refresh_app_home(
                        &db,
                        &state,
                        &bot_token,
                        &user_id,
                        HomeRefreshOptions {
                            origin: &origin,
                            command: &command,
                            is_admin,
                            admin_restricted,
                            doctor_flags,
                            live_auth_ok: None,
                            latest_release: None,
                            custom_icon_set: None,
                            status_banner: Some(":white_check_mark: Preferences saved."),
                            upgrade_notice: upgrade_notice.as_ref(),
                        },
                    )
                    .await;
                });
                return Response::empty();
            }

            if action.action_id == ACTION_HOME_RUN_DOCTOR {
                let is_admin =
                    resolve_is_admin_csv(admin_csv.as_deref(), Some(&bot_token), &user.id).await;
                if !is_admin {
                    return Response::empty();
                }
                let Some(db) = db_opt else {
                    log_error("home_doctor_db_binding_missing", json!({}));
                    return Response::empty();
                };
                let mut state = app_state;
                let mut doctor_flags = doctor_flags;
                let fallback_tok = fallback_static_bot_token(env, token_source, &bot_token);
                let command = slack_command(env);
                let user_id = user.id;
                let team_id = team.id;
                ctx.wait_until(async move {
                    let mut active_bot_token = bot_token;
                    let mut custom_icon_set = None;
                    let first_auth = auth_test(&active_bot_token).await;
                    let auth_res = match first_auth {
                        Err(err) if is_token_disconnected_error(&err.code) => {
                            if let Some(fb) = fallback_tok {
                                log_warn(
                                    "oauth_bot_token_fallback_to_secret",
                                    json!({ "code": err.code }),
                                );
                                let fb_res = auth_test(&fb).await;
                                if fb_res.is_ok() {
                                    active_bot_token = fb;
                                    doctor_flags.token_source = Some("worker_secret");
                                }
                                fb_res
                            } else {
                                Err(err)
                            }
                        }
                        other => other,
                    };
                    let live_auth_ok = match auth_res {
                        Ok(res) => {
                            let mut discovered_app_id = None;
                            if let Some(ref bot_id) = res.bot_id {
                                if let Ok(info) = get_bot_info(&active_bot_token, bot_id).await {
                                    custom_icon_set = info
                                        .icon_url
                                        .as_deref()
                                        .and_then(classify_slack_bot_icon_url);
                                    discovered_app_id = info.app_id;
                                }
                            }
                            maybe_sync_app_telemetry(
                                &db,
                                &state,
                                api_app_id.as_deref().or(discovered_app_id.as_deref()),
                                Some(&res.team_id),
                                res.oauth_scopes.as_deref(),
                                None,
                                None,
                                now,
                            )
                            .await;
                            if let Some(s) = res.oauth_scopes {
                                state.granted_scopes = Some(normalize_scopes_csv(&s));
                            }
                            if state.team_id.is_none() && !res.team_id.is_empty() {
                                state.team_id = Some(res.team_id);
                            }
                            if state.app_id.is_none() && discovered_app_id.is_some() {
                                state.app_id = discovered_app_id;
                            }
                            Some(true)
                        }
                        Err(err) => {
                            maybe_sync_app_telemetry(
                                &db,
                                &state,
                                api_app_id.as_deref(),
                                Some(&team_id),
                                err.oauth_scopes.as_deref(),
                                None,
                                None,
                                now,
                            )
                            .await;
                            if let Some(s) = err.oauth_scopes {
                                state.granted_scopes = Some(normalize_scopes_csv(&s));
                            }
                            Some(false)
                        }
                    };
                    let latest_release = fetch_latest_github_release_tag(APP_VERSION).await;
                    if let Some(ref tag) = latest_release {
                        let _ = save_latest_release_tag(&db, tag, now).await;
                    }
                    let update_available = latest_release
                        .as_deref()
                        .map(|latest| is_newer_version(APP_VERSION, latest))
                        .unwrap_or(false);
                    let eval =
                        evaluate_upgrade(state.granted_scopes.as_deref(), state.home_tab_enabled);
                    let all_ok = live_auth_ok == Some(true)
                        && !eval.needs_upgrade()
                        && state.events_verified_at.is_some()
                        && custom_icon_set != Some(false)
                        && !update_available;
                    let banner = if all_ok {
                        ":white_check_mark: Doctor check passed."
                    } else {
                        ":warning: Doctor check finished — review items under App health below."
                    };
                    refresh_app_home(
                        &db,
                        &state,
                        &active_bot_token,
                        &user_id,
                        HomeRefreshOptions {
                            origin: &origin,
                            command: &command,
                            is_admin,
                            admin_restricted,
                            doctor_flags,
                            live_auth_ok,
                            latest_release: latest_release.as_deref(),
                            custom_icon_set,
                            status_banner: Some(banner),
                            upgrade_notice: upgrade_notice.as_ref(),
                        },
                    )
                    .await;
                });
                return Response::empty();
            }

            if action.action_id == ACTION_HOME_REVOKE_WEB_SECRET {
                let id_hash = action.value.unwrap_or_default();
                let Some(db) = db_opt else {
                    log_error("home_revoke_db_binding_missing", json!({}));
                    return Response::empty();
                };
                let revoked = if !is_valid_id_hash(&id_hash) {
                    false
                } else {
                    match delete_secret_by_user(&db, &id_hash, &user.id).await {
                        Ok(deleted) => deleted,
                        Err(err) => {
                            log_error(
                                "home_revoke_db_delete_failed",
                                json!({ "error": err.to_string() }),
                            );
                            false
                        }
                    }
                };
                let banner = if revoked {
                    ":wastebasket: External link revoked."
                } else {
                    ":question: Link was already opened, revoked, or expired."
                };
                let state = app_state;
                let command = slack_command(env);
                let user_id = user.id;
                let team_id = team.id;
                ctx.wait_until(async move {
                    maybe_sync_app_telemetry(
                        &db,
                        &state,
                        api_app_id.as_deref(),
                        Some(&team_id),
                        None,
                        None,
                        None,
                        now,
                    )
                    .await;
                    let is_admin =
                        resolve_is_admin_csv(admin_csv.as_deref(), Some(&bot_token), &user_id)
                            .await;
                    refresh_app_home(
                        &db,
                        &state,
                        &bot_token,
                        &user_id,
                        HomeRefreshOptions {
                            origin: &origin,
                            command: &command,
                            is_admin,
                            admin_restricted,
                            doctor_flags,
                            live_auth_ok: None,
                            latest_release: None,
                            custom_icon_set: None,
                            status_banner: Some(banner),
                            upgrade_notice: upgrade_notice.as_ref(),
                        },
                    )
                    .await;
                });
                return Response::empty();
            }

            let selected_preset = match action.action_id.as_str() {
                ACTION_EXPIRY_PRESET_SELECT => action
                    .selected_option
                    .map(|o| normalize_expiry_preset(&o.value)),
                ACTION_EXPIRY_PRESET_4H => Some("4h"),
                ACTION_EXPIRY_PRESET_1D => Some("1d"),
                ACTION_EXPIRY_PRESET_7D => Some("7d"),
                _ => None,
            };
            if let Some(preset_label) = selected_preset {
                let Some(view) = view else {
                    return Response::empty();
                };
                let Some(view_id) = view.id.clone().filter(|s| !s.is_empty()) else {
                    return Response::empty();
                };
                let meta: ModalMetadata = match serde_json::from_str(&view.private_metadata) {
                    Ok(m) => m,
                    Err(_) => return Response::empty(),
                };
                if validate_response_url(&meta.response_url).is_err() {
                    return Response::empty();
                }

                let prefs = match db_opt.as_ref() {
                    Some(db) => match get_user_preferences(db, &user.id).await {
                        Ok(p) => p,
                        Err(err) => {
                            log_warn(
                                "preset_load_prefs_failed",
                                json!({ "error": err.to_string() }),
                            );
                            UserPreferences::default()
                        }
                    },
                    None => UserPreferences::default(),
                };
                let selected_delivery = view
                    .find_selected_option_by_prefix(DELIVERY_MODE_BLOCK_ID, DELIVERY_MODE_ACTION_ID)
                    .unwrap_or_else(|| DELIVERY_SLACK.to_string());
                let next_rev = meta.expiry_rev.wrapping_add(1);
                let next_expiry = modal_expiry_after(now, expiry_preset_secs(preset_label));
                let updated_view = build_create_secret_modal(
                    &meta.response_url,
                    next_expiry,
                    None,
                    Some(preset_label),
                    &selected_delivery,
                    &prefs.short_summary(),
                    upgrade_notice.as_ref(),
                    next_rev,
                    meta.delivery_rev,
                );
                let view_hash = view.hash;
                ctx.wait_until(async move {
                    if let Err(err) =
                        update_modal(&bot_token, &view_id, view_hash.as_deref(), &updated_view)
                            .await
                    {
                        log_error("update_modal_failed", json!({ "error": err.to_string() }));
                    }
                });
                return Response::empty();
            }

            Response::empty()
        }
    }
}

async fn authenticate_api_request(
    req: &Request,
    env: &Env,
    ctx: &Context,
    now: i64,
) -> std::result::Result<ActiveApiToken, Result<Response>> {
    let ip = client_ip_key(req);
    let auth_header = req.headers().get("authorization").ok().flatten();
    let Some(raw_token) = extract_bearer_token(auth_header.as_deref()) else {
        if !enforce_rate_limit(env, PUBLIC_RATE_LIMITER_BINDING, format!("api_unauth:{ip}")).await {
            log_warn("rate_limit_exceeded", json!({ "bucket": "api_unauth" }));
            return Err(rate_limited_json());
        }
        log_warn("api_missing_or_malformed_bearer", json!({}));
        return Err(no_store_json_status(
            401,
            &json!({ "ok": false, "error": "unauthorized" }),
        ));
    };

    if !enforce_rate_limit(env, API_RATE_LIMITER_BINDING, format!("api_ip:{ip}")).await {
        log_warn("rate_limit_exceeded", json!({ "bucket": "api_ip" }));
        return Err(rate_limited_json());
    }

    let db = match env.d1("DB") {
        Ok(d) => d,
        Err(err) => {
            log_error(
                "api_db_binding_missing",
                json!({ "error": err.to_string() }),
            );
            return Err(no_store_json_status(
                503,
                &json!({ "ok": false, "error": "database_unavailable" }),
            ));
        }
    };

    let token_hash = hash_api_token(raw_token);
    let token = match find_active_api_token(&db, &token_hash, now).await {
        Ok(Some(t)) => t,
        Ok(None) => {
            log_warn("api_invalid_or_revoked_token", json!({}));
            return Err(no_store_json_status(
                401,
                &json!({ "ok": false, "error": "unauthorized" }),
            ));
        }
        Err(err) => {
            log_error(
                "api_token_lookup_failed",
                json!({ "error": err.to_string() }),
            );
            return Err(no_store_json_status(
                503,
                &json!({ "ok": false, "error": "database_unavailable" }),
            ));
        }
    };

    if token.expires_at.is_some_and(|exp| exp <= now) {
        log_warn("api_expired_token", json!({ "token_id": token.token_id }));
        return Err(no_store_json_status(
            401,
            &json!({ "ok": false, "error": "unauthorized" }),
        ));
    }

    if !enforce_rate_limit(
        env,
        API_RATE_LIMITER_BINDING,
        format!("api_tok:{}", token.token_id),
    )
    .await
    {
        log_warn(
            "rate_limit_exceeded",
            json!({ "bucket": "api_tok", "token_id": token.token_id }),
        );
        return Err(rate_limited_json());
    }

    let should_touch = token
        .last_used_at
        .map(|ts| now.saturating_sub(ts) >= API_TOKEN_LAST_USED_MIN_INTERVAL_SECS)
        .unwrap_or(true);
    if should_touch {
        if let Ok(touch_db) = env.d1("DB") {
            let tid = token.token_id.clone();
            ctx.wait_until(async move {
                if let Err(err) = touch_api_token_last_used(&touch_db, &tid, now).await {
                    log_warn(
                        "api_token_touch_failed",
                        json!({ "token_id": tid, "error": err.to_string() }),
                    );
                }
            });
        }
    }

    Ok(token)
}

fn map_slack_api_error(err: &SlackApiError) -> Result<Response> {
    if err.code == "missing_scope" {
        return no_store_json_status(
            403,
            &json!({
                "ok": false,
                "error": "slack_missing_scope",
                "needed_scope": err.needed_scope,
                "message": "Slack bot token is missing a required scope. Add chat:write, im:write, users:read, and users:read.email under OAuth & Permissions, reinstall to your workspace, and update SLACK_BOT_TOKEN if rotated.",
            }),
        );
    }

    match err.code.as_str() {
        "users_not_found" | "user_not_found" | "channel_not_found" => no_store_json_status(
            404,
            &json!({
                "ok": false,
                "error": "slack_target_not_found",
                "slack_error": err.code,
            }),
        ),
        "not_in_channel" => no_store_json_status(
            422,
            &json!({
                "ok": false,
                "error": "slack_delivery_rejected",
                "slack_error": err.code,
                "message": "Invite the Secret Message bot to that channel before posting to it via the API.",
            }),
        ),
        "is_archived" | "cannot_dm_bot" | "user_is_bot" | "cannot_find_channel" => {
            no_store_json_status(
                422,
                &json!({
                    "ok": false,
                    "error": "slack_delivery_rejected",
                    "slack_error": err.code,
                }),
            )
        }
        _ => no_store_json_status(
            502,
            &json!({
                "ok": false,
                "error": "slack_api_error",
                "slack_error": err.code,
            }),
        ),
    }
}

async fn handle_api_create_secret(req: &mut Request, env: &Env, ctx: &Context) -> Result<Response> {
    let (_, encryption_key) = match load_base_secrets(env) {
        Ok(b) => b,
        Err(missing) => {
            log_warn("api_unconfigured", json!({ "missing": missing }));
            return no_store_json_status(
                503,
                &json!({
                    "ok": false,
                    "error": "worker_unconfigured",
                    "missing_secrets": missing,
                }),
            );
        }
    };

    let now = now_unix_secs();
    let token = match authenticate_api_request(req, env, ctx, now).await {
        Ok(t) => t,
        Err(resp) => return resp,
    };

    let raw_body = match read_body_capped(req, MAX_API_BODY_BYTES).await {
        Ok(b) => b,
        Err(BodyReadError::TooLarge) => {
            return no_store_json_status(
                413,
                &json!({ "ok": false, "error": "payload_too_large" }),
            );
        }
        Err(BodyReadError::ReadFailed) => {
            return no_store_json_status(400, &json!({ "ok": false, "error": "bad_request" }));
        }
    };

    let parsed_req: CreateSecretRequest = match serde_json::from_slice(&raw_body) {
        Ok(r) => r,
        Err(_) => {
            return no_store_json_status(
                400,
                &json!({
                    "ok": false,
                    "error": "invalid_json",
                    "message": "Request body must be valid JSON containing 'secret' and one target ('channel', 'user', 'email', or 'link': true).",
                }),
            );
        }
    };

    let validated = match validate_create_secret_request(parsed_req, now) {
        Ok(v) => v,
        Err(err) => {
            return no_store_json_status(
                400,
                &json!({
                    "ok": false,
                    "error": err.code(),
                    "message": err.to_string(),
                }),
            );
        }
    };

    if !is_delivery_target_permitted(
        &validated.target,
        token.allowed_modes.as_deref(),
        token.allowed_targets.as_deref(),
    ) {
        log_warn(
            "api_target_not_allowed",
            json!({ "token_id": token.token_id }),
        );
        return no_store_json_status(
            403,
            &json!({
                "ok": false,
                "error": "target_not_allowed",
                "message": "This API token is not permitted to deliver secrets to the requested target or delivery mode.",
            }),
        );
    }

    let db_opt = env.d1("DB").ok();

    if matches!(validated.target, DeliveryTarget::WebLink) {
        let (secret_id, id_hash, ciphertext) =
            match store_secret_params(&validated.secret, &encryption_key) {
                Ok(v) => v,
                Err(reason) => {
                    log_error(
                        "api_encrypt_failed",
                        json!({ "token_id": token.token_id, "reason": reason }),
                    );
                    return no_store_json_status(
                        500,
                        &json!({ "ok": false, "error": "encrypt_failed" }),
                    );
                }
            };

        let Some(db) = db_opt else {
            log_error("api_db_binding_missing", json!({}));
            return no_store_json_status(
                503,
                &json!({ "ok": false, "error": "database_unavailable" }),
            );
        };

        if let Err(err) = insert_secret(
            &db,
            NewSecretRow {
                id_hash: &id_hash,
                ciphertext: &ciphertext,
                expires_at: validated.expires_at,
                created_at: now,
                delivery_mode: "web",
                label: validated.label.as_deref(),
                created_by_token_id: Some(&token.token_id),
                created_by_user_id: None,
                notify_on_open: false,
            },
        )
        .await
        {
            log_error(
                "api_db_insert_failed",
                json!({ "token_id": token.token_id, "error": err.to_string() }),
            );
            return no_store_json_status(500, &json!({ "ok": false, "error": "storage_failed" }));
        }

        let url = format!(
            "{}/s#{secret_id}",
            effective_origin(req, env).trim_end_matches('/')
        );
        return no_store_json_status(
            201,
            &json!({
                "ok": true,
                "id_hash": id_hash,
                "url": url,
                "expires_at": validated.expires_at,
            }),
        );
    }

    let (mut bot_token, mut token_source, _) =
        match resolve_bot_context(env, db_opt.as_ref(), &encryption_key).await {
            Ok(ctx_vals) => ctx_vals,
            Err(missing) => {
                log_warn("api_unconfigured", json!({ "missing": missing }));
                return no_store_json_status(
                    503,
                    &json!({
                        "ok": false,
                        "error": "worker_unconfigured",
                        "missing_secrets": missing,
                    }),
                );
            }
        };

    let target_channel = match validated.target {
        DeliveryTarget::WebLink => unreachable!("handled above"),
        DeliveryTarget::Channel(channel_id) => channel_id,
        DeliveryTarget::User(user_id) => {
            let res = match open_dm_channel(&bot_token, &user_id).await {
                Err(err) if is_token_disconnected_error(&err.code) => {
                    if let Some(fb) = fallback_static_bot_token(env, token_source, &bot_token) {
                        log_warn(
                            "oauth_bot_token_fallback_to_secret",
                            json!({ "code": err.code }),
                        );
                        bot_token = fb;
                        token_source = TokenSource::WorkerSecret;
                        open_dm_channel(&bot_token, &user_id).await
                    } else {
                        Err(err)
                    }
                }
                other => other,
            };
            match res {
                Ok(dm_id) => dm_id,
                Err(err) => {
                    log_error(
                        "api_open_dm_failed",
                        json!({ "token_id": token.token_id, "error": err.to_string() }),
                    );
                    return map_slack_api_error(&err);
                }
            }
        }
        DeliveryTarget::Email(email) => {
            let lookup_res = match lookup_user_by_email(&bot_token, &email).await {
                Err(err) if is_token_disconnected_error(&err.code) => {
                    if let Some(fb) = fallback_static_bot_token(env, token_source, &bot_token) {
                        log_warn(
                            "oauth_bot_token_fallback_to_secret",
                            json!({ "code": err.code }),
                        );
                        bot_token = fb;
                        token_source = TokenSource::WorkerSecret;
                        lookup_user_by_email(&bot_token, &email).await
                    } else {
                        Err(err)
                    }
                }
                other => other,
            };
            let user_id = match lookup_res {
                Ok(uid) => uid,
                Err(err) => {
                    log_error(
                        "api_lookup_email_failed",
                        json!({ "token_id": token.token_id, "error": err.to_string() }),
                    );
                    return map_slack_api_error(&err);
                }
            };
            match open_dm_channel(&bot_token, &user_id).await {
                Ok(dm_id) => dm_id,
                Err(err) => {
                    log_error(
                        "api_open_dm_failed",
                        json!({ "token_id": token.token_id, "error": err.to_string() }),
                    );
                    return map_slack_api_error(&err);
                }
            }
        }
    };

    let (secret_id, id_hash, ciphertext) =
        match store_secret_params(&validated.secret, &encryption_key) {
            Ok(v) => v,
            Err(reason) => {
                log_error(
                    "api_encrypt_failed",
                    json!({ "token_id": token.token_id, "reason": reason }),
                );
                return no_store_json_status(
                    500,
                    &json!({ "ok": false, "error": "encrypt_failed" }),
                );
            }
        };

    let Some(db) = db_opt else {
        log_error("api_db_binding_missing", json!({}));
        return no_store_json_status(
            503,
            &json!({ "ok": false, "error": "database_unavailable" }),
        );
    };

    if let Err(err) = insert_secret(
        &db,
        NewSecretRow {
            id_hash: &id_hash,
            ciphertext: &ciphertext,
            expires_at: validated.expires_at,
            created_at: now,
            delivery_mode: "slack",
            label: validated.label.as_deref(),
            created_by_token_id: Some(&token.token_id),
            created_by_user_id: None,
            notify_on_open: false,
        },
    )
    .await
    {
        log_error(
            "api_db_insert_failed",
            json!({ "token_id": token.token_id, "error": err.to_string() }),
        );
        return no_store_json_status(500, &json!({ "ok": false, "error": "storage_failed" }));
    }

    let message = build_api_secret_chat_message(
        &target_channel,
        &token.name,
        validated.label.as_deref(),
        &secret_id,
        validated.expires_at,
    );

    let post_res = match post_chat_message(&bot_token, &message).await {
        Err(err) if is_token_disconnected_error(&err.code) => {
            if let Some(fb) = fallback_static_bot_token(env, token_source, &bot_token) {
                log_warn(
                    "oauth_bot_token_fallback_to_secret",
                    json!({ "code": err.code }),
                );
                post_chat_message(&fb, &message).await
            } else {
                Err(err)
            }
        }
        other => other,
    };
    match post_res {
        Ok((posted_channel, ts)) => no_store_json_status(
            201,
            &json!({
                "ok": true,
                "id_hash": id_hash,
                "channel": posted_channel,
                "ts": ts,
                "expires_at": validated.expires_at,
            }),
        ),
        Err(err) => {
            log_error(
                "api_post_message_failed",
                json!({ "token_id": token.token_id, "error": err.to_string() }),
            );
            let _ = delete_secret_unconditional(&db, &id_hash).await;
            map_slack_api_error(&err)
        }
    }
}

async fn handle_api_revoke_secret(
    req: &Request,
    env: &Env,
    ctx: &Context,
    id_hash: &str,
) -> Result<Response> {
    let now = now_unix_secs();
    let token = match authenticate_api_request(req, env, ctx, now).await {
        Ok(t) => t,
        Err(resp) => return resp,
    };

    if !is_valid_id_hash(id_hash) {
        return no_store_json_status(
            400,
            &json!({
                "ok": false,
                "error": "invalid_id_hash",
                "message": "Expected a 64-character hex SHA-256 id_hash.",
            }),
        );
    }

    let db = match env.d1("DB") {
        Ok(d) => d,
        Err(err) => {
            log_error(
                "api_db_binding_missing",
                json!({ "error": err.to_string() }),
            );
            return no_store_json_status(
                503,
                &json!({ "ok": false, "error": "database_unavailable" }),
            );
        }
    };

    match delete_secret_by_owner(&db, id_hash, &token.token_id).await {
        Ok(true) => no_store_json_status(
            200,
            &json!({
                "ok": true,
                "revoked": true,
                "id_hash": id_hash,
            }),
        ),
        Ok(false) => no_store_json_status(
            404,
            &json!({
                "ok": false,
                "error": "secret_not_found",
            }),
        ),
        Err(err) => {
            log_error(
                "api_db_revoke_failed",
                json!({ "token_id": token.token_id, "error": err.to_string() }),
            );
            no_store_json_status(500, &json!({ "ok": false, "error": "storage_failed" }))
        }
    }
}

async fn handle_web_reveal_page(req: &Request) -> Result<Response> {
    let secure = request_origin(req).starts_with("https://");
    let nonce_bytes = match random_bytes::<16>() {
        Ok(b) => b,
        Err(_) => return Response::error("Internal Server Error", 500),
    };
    let nonce = hex_encode_16(nonce_bytes);
    web_reveal_html_page(render_web_reveal_page(&nonce, APP_VERSION), &nonce, secure)
}

async fn handle_web_secret_status(req: &Request, env: &Env, id_hash: &str) -> Result<Response> {
    if !enforce_rate_limit(
        env,
        PUBLIC_RATE_LIMITER_BINDING,
        format!("web_status:{}", client_ip_key(req)),
    )
    .await
    {
        log_warn("rate_limit_exceeded", json!({ "bucket": "web_status" }));
        return rate_limited_json();
    }
    if !is_valid_id_hash(id_hash) {
        return no_store_json_status(400, &json!({ "ok": false, "error": "invalid_id_hash" }));
    }
    let db = match env.d1("DB") {
        Ok(d) => d,
        Err(err) => {
            log_error(
                "web_status_db_binding_missing",
                json!({ "error": err.to_string() }),
            );
            return no_store_json_status(
                503,
                &json!({ "ok": false, "error": "database_unavailable" }),
            );
        }
    };
    let now = now_unix_secs();
    match get_web_secret_status(&db, id_hash).await {
        Ok(Some(row)) if row.expires_at > now => no_store_json_status(
            200,
            &json!({
                "ok": true,
                "available": true,
                "expires_at": row.expires_at,
                "label": row.label,
            }),
        ),
        Ok(_) => no_store_json_status(404, &json!({ "ok": false, "available": false })),
        Err(err) => {
            log_error(
                "web_status_query_failed",
                json!({ "error": err.to_string() }),
            );
            no_store_json_status(500, &json!({ "ok": false, "error": "storage_failed" }))
        }
    }
}

async fn handle_web_secret_reveal(req: &mut Request, env: &Env, ctx: &Context) -> Result<Response> {
    if !enforce_rate_limit(
        env,
        PUBLIC_RATE_LIMITER_BINDING,
        format!("web_reveal:{}", client_ip_key(req)),
    )
    .await
    {
        log_warn("rate_limit_exceeded", json!({ "bucket": "web_reveal" }));
        return rate_limited_json();
    }

    let req_origin = request_origin(req);
    let sfs = req.headers().get("sec-fetch-site").ok().flatten();
    let hdr_origin = req.headers().get("origin").ok().flatten();
    if !is_same_origin_post(&req_origin, sfs.as_deref(), hdr_origin.as_deref()) {
        return no_store_json_status(403, &json!({ "ok": false, "error": "forbidden" }));
    }

    let content_type = req
        .headers()
        .get("content-type")
        .ok()
        .flatten()
        .unwrap_or_default();
    let media_type = content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if media_type != "application/json" {
        return no_store_json_status(
            415,
            &json!({ "ok": false, "error": "unsupported_media_type" }),
        );
    }

    let (_, encryption_key) = match load_base_secrets(env) {
        Ok(b) => b,
        Err(missing) => {
            log_warn("web_reveal_unconfigured", json!({ "missing": missing }));
            return no_store_json_status(
                503,
                &json!({
                    "ok": false,
                    "error": "worker_unconfigured",
                }),
            );
        }
    };

    let raw_body = match read_body_capped(req, MAX_API_BODY_BYTES).await {
        Ok(b) => b,
        Err(BodyReadError::TooLarge) => {
            return no_store_json_status(
                413,
                &json!({ "ok": false, "error": "payload_too_large" }),
            );
        }
        Err(BodyReadError::ReadFailed) => {
            return no_store_json_status(400, &json!({ "ok": false, "error": "bad_request" }));
        }
    };

    #[derive(serde::Deserialize)]
    struct RevealRequest {
        secret_id: String,
    }

    let parsed: RevealRequest = match serde_json::from_slice(&raw_body) {
        Ok(r) => r,
        Err(_) => {
            return no_store_json_status(400, &json!({ "ok": false, "error": "invalid_json" }));
        }
    };
    let secret_id = parsed.secret_id.trim();
    if !is_valid_secret_id(secret_id) {
        return no_store_json_status(400, &json!({ "ok": false, "error": "invalid_secret_id" }));
    }

    let Some(db) = env.d1("DB").ok() else {
        log_error("web_reveal_db_binding_missing", json!({}));
        return no_store_json_status(
            503,
            &json!({ "ok": false, "error": "database_unavailable" }),
        );
    };

    let id_hash = hash_secret_id(secret_id);
    let now = now_unix_secs();

    let row = match take_secret_atomic(&db, &id_hash, "web").await {
        Ok(Some(r)) => r,
        Ok(None) => {
            return no_store_json_status(404, &json!({ "ok": false, "error": "secret_not_found" }));
        }
        Err(err) => {
            log_error(
                "web_reveal_db_delete_failed",
                json!({ "error": err.to_string() }),
            );
            return no_store_json_status(500, &json!({ "ok": false, "error": "storage_failed" }));
        }
    };

    if row.expires_at <= now {
        return no_store_json_status(404, &json!({ "ok": false, "error": "secret_expired" }));
    }

    let plaintext = match decrypt_v1_with_fallback(env, &row.ciphertext, secret_id, &encryption_key)
    {
        Ok(p) => p,
        Err(err) => {
            log_error(
                "web_reveal_decrypt_failed",
                json!({ "error": err.to_string() }),
            );
            return no_store_json_status(500, &json!({ "ok": false, "error": "decrypt_failed" }));
        }
    };

    if row.notify_on_open != 0 {
        if let Some(uid) = row.created_by_user_id.filter(|s| !s.is_empty()) {
            if let Ok((bot_token, _, _)) =
                resolve_bot_context(env, Some(&db), &encryption_key).await
            {
                let notif_label = row.label.clone();
                ctx.wait_until(async move {
                    match open_dm_channel(&bot_token, &uid).await {
                        Ok(dm_id) => {
                            let msg =
                                build_web_opened_notification(&dm_id, notif_label.as_deref(), now);
                            if let Err(err) = post_chat_message(&bot_token, &msg).await {
                                log_warn(
                                    "web_open_notify_post_failed",
                                    json!({ "error": err.to_string() }),
                                );
                            }
                        }
                        Err(err) => {
                            log_warn(
                                "web_open_notify_dm_failed",
                                json!({ "error": err.to_string() }),
                            );
                        }
                    }
                });
            }
        }
    }

    no_store_json_status(
        200,
        &json!({
            "ok": true,
            "secret": plaintext,
            "label": row.label,
        }),
    )
}
