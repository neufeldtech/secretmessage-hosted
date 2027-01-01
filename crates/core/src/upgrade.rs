use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use serde_json::Value;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use url::form_urlencoded::Serializer;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

pub const REQUIRED_BOT_SCOPES: &[&str] = &[
    "commands",
    "chat:write",
    "im:write",
    "users:read",
    "users:read.email",
];
pub const UPGRADE_TOKEN_TTL_SECS: i64 = 1_800;
pub const UPGRADE_HANDOFF_TTL_SECS: i64 = 300;
pub const OAUTH_STATE_TTL_SECS: i64 = 600;

const SIGNING_HKDF_SALT: &[u8] = b"secretmessage:v1:signing";

const UPGRADE_TOKEN_DOMAIN: &[u8] = b"secretmessage:v1:upgrade_token:";
const UPGRADE_HANDOFF_DOMAIN: &[u8] = b"secretmessage:v1:upgrade_handoff:";
const UPGRADE_CSRF_DOMAIN: &[u8] = b"secretmessage:v1:upgrade_csrf:";
const OAUTH_STATE_DOMAIN: &[u8] = b"secretmessage:v1:oauth_state:";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeEvaluation {
    pub missing_scopes: Vec<&'static str>,
    pub home_tab_disabled: bool,
    pub scopes_known: bool,
}

impl UpgradeEvaluation {
    pub fn needs_upgrade(&self) -> bool {
        !self.missing_scopes.is_empty() || self.home_tab_disabled
    }

    pub fn short_slack_summary(&self) -> String {
        let mut parts = Vec::new();
        if !self.missing_scopes.is_empty() {
            let formatted = self
                .missing_scopes
                .iter()
                .map(|s| format!("`{s}`"))
                .collect::<Vec<_>>()
                .join(", ");
            parts.push(format!("Missing permissions: {formatted}"));
        }
        if self.home_tab_disabled {
            parts.push("App Home disabled".to_string());
        }
        parts.join(" · ")
    }

    pub fn affected_features(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.missing_scopes.contains(&"commands") {
            out.push("Slash command (/secret) interactions");
        }
        if self.missing_scopes.contains(&"chat:write") {
            out.push("REST API delivery and DM-on-open alerts");
        }
        if self.missing_scopes.contains(&"im:write") {
            out.push("Opening DMs for REST API user/email delivery and link-opened alerts");
        }
        if self.missing_scopes.contains(&"users:read")
            || self.missing_scopes.contains(&"users:read.email")
        {
            out.push("REST API delivery by email address");
        }
        if self.home_tab_disabled {
            out.push("App Home tab (preferences and active web link list)");
        }
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeTokenClaims {
    pub exp: i64,
    pub team_id: String,
    pub user_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthStateClaims {
    pub exp: i64,
    pub user_id: String,
}

/// Parses a comma- or whitespace-separated OAuth scopes header into a sorted, deduplicated list.
pub fn parse_scopes_csv(raw: &str) -> Vec<String> {
    let mut scopes: Vec<String> = raw
        .split(|c: char| c == ',' || c.is_whitespace())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    scopes.sort();
    scopes.dedup();
    scopes
}

/// Returns a normalized canonical CSV string for storing and comparing OAuth scopes.
pub fn normalize_scopes_csv(raw: &str) -> String {
    parse_scopes_csv(raw).join(",")
}

/// Returns required bot scopes missing from `granted_csv` (`None` means unknown yet).
pub fn missing_required_scopes(granted_csv: Option<&str>) -> Vec<&'static str> {
    let Some(raw) = granted_csv else {
        return Vec::new();
    };
    let granted = parse_scopes_csv(raw);
    REQUIRED_BOT_SCOPES
        .iter()
        .copied()
        .filter(|req| !granted.iter().any(|g| g == req))
        .collect()
}

/// Returns `true` if scopes are unknown yet or include both `im:write` and `chat:write`.
pub fn has_dm_alert_scopes(granted_csv: Option<&str>) -> bool {
    let Some(raw) = granted_csv else {
        return true;
    };
    let granted = parse_scopes_csv(raw);
    granted.iter().any(|s| s == "im:write") && granted.iter().any(|s| s == "chat:write")
}

/// Evaluates whether the Slack app needs a manifest sync or reinstall based on passive telemetry.
pub fn evaluate_upgrade(
    granted_csv: Option<&str>,
    home_tab_enabled: Option<bool>,
) -> UpgradeEvaluation {
    UpgradeEvaluation {
        missing_scopes: missing_required_scopes(granted_csv),
        home_tab_disabled: home_tab_enabled == Some(false),
        scopes_known: granted_csv.is_some(),
    }
}

/// Evaluates the explicit `ADMIN_USER_IDS` CSV allowlist.
///
/// - Returns `Some(false)` if `user_id` is empty.
/// - Returns `Some(true)` / `Some(false)` if `ADMIN_USER_IDS` contains at least one non-empty entry.
/// - Returns `None` if `ADMIN_USER_IDS` is unset or empty, signalling the caller to resolve
///   workspace admin status via Slack `users.info` (and fail closed on any error).
pub fn check_admin_allowlist(admin_user_ids_csv: Option<&str>, user_id: &str) -> Option<bool> {
    let trimmed_user = user_id.trim();
    if trimmed_user.is_empty() {
        return Some(false);
    }
    let csv = admin_user_ids_csv?;
    let mut allowed_ids = csv
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .peekable();
    allowed_ids.peek()?;
    Some(allowed_ids.any(|allowed| allowed == trimmed_user))
}

/// Returns `true` only if `ADMIN_USER_IDS` is configured and explicitly lists `user_id`.
/// Fails closed (`false`) when `ADMIN_USER_IDS` is unset or empty.
pub fn is_admin_user(admin_user_ids_csv: Option<&str>, user_id: &str) -> bool {
    check_admin_allowlist(admin_user_ids_csv, user_id).unwrap_or(false)
}

/// Returns `true` only if a Slack `users.info` `user` object represents an active,
/// non-bot, non-guest workspace admin/owner matching `expected_user_id`.
pub fn parse_slack_user_is_workspace_admin(user_obj: &Value, expected_user_id: &str) -> bool {
    let expected = expected_user_id.trim();
    if expected.is_empty() {
        return false;
    }
    let Some(actual_id) = user_obj.get("id").and_then(Value::as_str).map(str::trim) else {
        return false;
    };
    if actual_id != expected {
        return false;
    }
    if user_obj.get("deleted").and_then(Value::as_bool) == Some(true) {
        return false;
    }
    if user_obj.get("is_bot").and_then(Value::as_bool) == Some(true) {
        return false;
    }
    if user_obj.get("is_restricted").and_then(Value::as_bool) == Some(true)
        || user_obj.get("is_ultra_restricted").and_then(Value::as_bool) == Some(true)
    {
        return false;
    }
    user_obj.get("is_primary_owner").and_then(Value::as_bool) == Some(true)
        || user_obj.get("is_owner").and_then(Value::as_bool) == Some(true)
        || user_obj.get("is_admin").and_then(Value::as_bool) == Some(true)
}

fn is_valid_token_claim_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 64
        && raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn derive_signing_key(secret: &str, domain: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
    if secret.is_empty() || domain.is_empty() {
        return None;
    }
    let hk = Hkdf::<Sha256>::new(Some(SIGNING_HKDF_SALT), secret.as_bytes());
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(domain, okm.as_mut()).ok()?;
    Some(okm)
}

fn hmac_hex(pepper: &str, domain: &[u8], payload: &str) -> Option<String> {
    let key = derive_signing_key(pepper, domain)?;
    let mut mac = HmacSha256::new_from_slice(key.as_ref()).ok()?;
    mac.update(domain);
    mac.update(payload.as_bytes());
    Some(hex::encode(mac.finalize().into_bytes()))
}

fn verify_hmac_hex(pepper: &str, domain: &[u8], payload: &str, sig_hex: &str) -> bool {
    if sig_hex.len() != 64 {
        return false;
    }
    let Some(key) = derive_signing_key(pepper, domain) else {
        return false;
    };
    let Ok(expected) = hex::decode(sig_hex) else {
        return false;
    };
    let Ok(mut mac) = HmacSha256::new_from_slice(key.as_ref()) else {
        return false;
    };
    mac.update(domain);
    mac.update(payload.as_bytes());
    mac.verify_slice(&expected).is_ok()
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

fn sign_scoped_upgrade_token(
    pepper: &str,
    domain: &[u8],
    ttl_secs: i64,
    team_id: &str,
    user_id: &str,
    now_unix: i64,
) -> Option<String> {
    if !is_valid_token_claim_id(team_id) || !is_valid_token_claim_id(user_id) {
        return None;
    }
    let exp = now_unix.saturating_add(ttl_secs);
    let payload = format!("{exp}.{team_id}.{user_id}");
    let sig = hmac_hex(pepper, domain, &payload)?;
    Some(format!("{payload}.{sig}"))
}

fn verify_scoped_upgrade_token(
    pepper: &str,
    domain: &[u8],
    max_ttl_secs: i64,
    token: &str,
    now_unix: i64,
) -> Option<UpgradeTokenClaims> {
    let mut parts = token.split('.');
    let exp_str = parts.next()?;
    let team_id = parts.next()?;
    let user_id = parts.next()?;
    let sig_hex = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if !is_valid_token_claim_id(team_id) || !is_valid_token_claim_id(user_id) {
        return None;
    }
    let exp: i64 = exp_str.parse().ok()?;
    if exp <= now_unix || exp > now_unix.saturating_add(max_ttl_secs + 60) {
        return None;
    }
    let payload = format!("{exp_str}.{team_id}.{user_id}");
    if !verify_hmac_hex(pepper, domain, &payload, sig_hex) {
        return None;
    }
    Some(UpgradeTokenClaims {
        exp,
        team_id: team_id.to_string(),
        user_id: user_id.to_string(),
    })
}

/// Signs a short-lived admin session cookie token for `/upgrade` and `/oauth/install`.
pub fn sign_upgrade_token(
    pepper: &str,
    team_id: &str,
    user_id: &str,
    now_unix: i64,
) -> Option<String> {
    sign_scoped_upgrade_token(
        pepper,
        UPGRADE_TOKEN_DOMAIN,
        UPGRADE_TOKEN_TTL_SECS,
        team_id,
        user_id,
        now_unix,
    )
}

/// Verifies a signed upgrade session token in constant time and enforces expiration.
pub fn verify_upgrade_token(
    pepper: &str,
    token: &str,
    now_unix: i64,
) -> Option<UpgradeTokenClaims> {
    verify_scoped_upgrade_token(
        pepper,
        UPGRADE_TOKEN_DOMAIN,
        UPGRADE_TOKEN_TTL_SECS,
        token,
        now_unix,
    )
}

/// Signs a short-lived fragment handoff token exchanged via `POST /upgrade/session`.
pub fn sign_upgrade_handoff_token(
    pepper: &str,
    team_id: &str,
    user_id: &str,
    now_unix: i64,
) -> Option<String> {
    sign_scoped_upgrade_token(
        pepper,
        UPGRADE_HANDOFF_DOMAIN,
        UPGRADE_HANDOFF_TTL_SECS,
        team_id,
        user_id,
        now_unix,
    )
}

/// Verifies a short-lived fragment handoff token in constant time and enforces expiration.
pub fn verify_upgrade_handoff_token(
    pepper: &str,
    token: &str,
    now_unix: i64,
) -> Option<UpgradeTokenClaims> {
    verify_scoped_upgrade_token(
        pepper,
        UPGRADE_HANDOFF_DOMAIN,
        UPGRADE_HANDOFF_TTL_SECS,
        token,
        now_unix,
    )
}

/// Derives a domain-separated CSRF token bound to an active admin session cookie value.
pub fn derive_upgrade_csrf_token(pepper: &str, session_token: &str) -> Option<String> {
    if session_token.trim().is_empty() {
        return None;
    }
    hmac_hex(pepper, UPGRADE_CSRF_DOMAIN, session_token)
}

/// Verifies a session-bound CSRF token in constant time.
pub fn verify_upgrade_csrf_token(pepper: &str, session_token: &str, csrf_token: &str) -> bool {
    if session_token.trim().is_empty() {
        return false;
    }
    verify_hmac_hex(
        pepper,
        UPGRADE_CSRF_DOMAIN,
        session_token,
        csrf_token.trim(),
    )
}

/// Signs a short-lived CSRF `state` token for the single-workspace OAuth v2 flow.
pub fn sign_oauth_state(
    pepper: &str,
    nonce: [u8; 16],
    user_id: &str,
    now_unix: i64,
) -> Option<String> {
    if !is_valid_token_claim_id(user_id) {
        return None;
    }
    let exp = now_unix.saturating_add(OAUTH_STATE_TTL_SECS);
    let nonce_hex = hex::encode(nonce);
    let payload = format!("{exp}.{nonce_hex}.{user_id}");
    let sig = hmac_hex(pepper, OAUTH_STATE_DOMAIN, &payload)?;
    Some(format!("{payload}.{sig}"))
}

/// Verifies OAuth `state` against the `HttpOnly` cookie, HMAC signature, and expiration.
pub fn verify_oauth_state(
    pepper: &str,
    state: &str,
    cookie_state: &str,
    now_unix: i64,
) -> Option<OAuthStateClaims> {
    if state.is_empty() || !constant_time_eq(state, cookie_state) {
        return None;
    }
    let mut parts = state.split('.');
    let exp_str = parts.next()?;
    let nonce_hex = parts.next()?;
    let user_id = parts.next()?;
    let sig_hex = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if nonce_hex.len() != 32 || !nonce_hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    if !is_valid_token_claim_id(user_id) {
        return None;
    }
    let exp: i64 = exp_str.parse().ok()?;
    if exp <= now_unix || exp > now_unix.saturating_add(OAUTH_STATE_TTL_SECS + 60) {
        return None;
    }
    let payload = format!("{exp_str}.{nonce_hex}.{user_id}");
    if !verify_hmac_hex(pepper, OAUTH_STATE_DOMAIN, &payload, sig_hex) {
        return None;
    }
    Some(OAuthStateClaims {
        exp,
        user_id: user_id.to_string(),
    })
}

/// Builds a Slack OAuth v2 authorize URL requesting all required bot scopes.
pub fn build_oauth_authorize_url(
    client_id: &str,
    redirect_uri: &str,
    state: &str,
    team_id: Option<&str>,
) -> String {
    let scope = REQUIRED_BOT_SCOPES.join(",");
    let mut ser = Serializer::new(String::new());
    ser.append_pair("client_id", client_id);
    ser.append_pair("scope", &scope);
    ser.append_pair("redirect_uri", redirect_uri);
    ser.append_pair("state", state);
    if let Some(tid) = team_id.map(str::trim).filter(|s| !s.is_empty()) {
        ser.append_pair("team", tid);
    }
    format!("https://slack.com/oauth/v2/authorize?{}", ser.finish())
}

/// Validates a Slack application ID (e.g. `A0123ABCD`).
pub fn is_valid_slack_app_id(raw: &str) -> bool {
    raw.starts_with('A')
        && (5..=32).contains(&raw.len())
        && raw.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Validates a Slack workspace/team or enterprise ID (e.g. `T0BCJDZ8Q`).
pub fn is_valid_slack_team_id(raw: &str) -> bool {
    (raw.starts_with('T') || raw.starts_with('E'))
        && (5..=32).contains(&raw.len())
        && raw.bytes().all(|b| b.is_ascii_alphanumeric())
}

pub fn slack_app_manifest_url(team_id: Option<&str>, app_id: Option<&str>) -> String {
    match (
        team_id.map(str::trim).filter(|s| is_valid_slack_team_id(s)),
        app_id.map(str::trim).filter(|s| is_valid_slack_app_id(s)),
    ) {
        (Some(tid), Some(aid)) => {
            format!("https://app.slack.com/app-settings/{tid}/{aid}/app-manifest")
        }
        (None, Some(aid)) => format!("https://api.slack.com/apps/{aid}/app-manifest"),
        _ => "https://api.slack.com/apps".to_string(),
    }
}

pub fn slack_app_general_url(team_id: Option<&str>, app_id: Option<&str>) -> String {
    match (
        team_id.map(str::trim).filter(|s| is_valid_slack_team_id(s)),
        app_id.map(str::trim).filter(|s| is_valid_slack_app_id(s)),
    ) {
        (Some(tid), Some(aid)) => {
            format!("https://app.slack.com/app-settings/{tid}/{aid}/general")
        }
        (None, Some(aid)) => format!("https://api.slack.com/apps/{aid}/general"),
        _ => "https://api.slack.com/apps".to_string(),
    }
}

/// Classifies a Slack `bots.info` icon URL as custom (`Some(true)`), default robot (`Some(false)`),
/// or unknown (`None`).
pub fn classify_slack_bot_icon_url(icon_url: &str) -> Option<bool> {
    let parsed = url::Url::parse(icon_url.trim()).ok()?;
    match parsed.host_str()? {
        "avatars.slack-edge.com" => Some(true),
        "a.slack-edge.com" => Some(false),
        _ => None,
    }
}

pub fn slack_app_oauth_url(team_id: Option<&str>, app_id: Option<&str>) -> String {
    match (
        team_id.map(str::trim).filter(|s| is_valid_slack_team_id(s)),
        app_id.map(str::trim).filter(|s| is_valid_slack_app_id(s)),
    ) {
        (Some(tid), Some(aid)) => format!("https://app.slack.com/app-settings/{tid}/{aid}/oauth"),
        (None, Some(aid)) => format!("https://api.slack.com/apps/{aid}/oauth"),
        _ => "https://api.slack.com/apps".to_string(),
    }
}

pub fn slack_app_redirect_url(app_id: Option<&str>) -> Option<String> {
    app_id
        .map(str::trim)
        .filter(|s| is_valid_slack_app_id(s))
        .map(|id| format!("https://slack.com/app_redirect?app={id}"))
}

/// Encodes key-value pairs as `application/x-www-form-urlencoded`.
pub fn encode_form_pairs(pairs: &[(&str, &str)]) -> String {
    let mut ser = Serializer::new(String::new());
    for (k, v) in pairs {
        ser.append_pair(k, v);
    }
    ser.finish()
}

/// Extracts a single field from an `application/x-www-form-urlencoded` body.
pub fn parse_form_param(form_body: &str, key: &str) -> Option<String> {
    url::form_urlencoded::parse(form_body.as_bytes())
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
}

/// Verifies a browser same-origin POST using Fetch Metadata (`Sec-Fetch-Site`) and `Origin`.
///
/// Allows `Origin: null` ONLY when `Sec-Fetch-Site: same-origin` is explicitly present
/// (browsers send `Origin: null` for same-origin form POSTs from `Referrer-Policy: no-referrer` pages).
/// Rejects cross-site requests and requests with neither a matching `Origin` nor `Sec-Fetch-Site: same-origin`.
pub fn is_same_origin_post(
    expected_origin: &str,
    sec_fetch_site: Option<&str>,
    origin_header: Option<&str>,
) -> bool {
    let expected = expected_origin.trim().trim_end_matches('/');
    if expected.is_empty() {
        return false;
    }
    let sfs = sec_fetch_site.map(|s| s.trim().to_ascii_lowercase());
    let sfs_is_same_origin = match sfs.as_deref() {
        Some("same-origin") => true,
        Some(_) => return false,
        None => false,
    };
    match origin_header.map(|o| o.trim().trim_end_matches('/')) {
        Some(hdr) if hdr.eq_ignore_ascii_case("null") => sfs_is_same_origin,
        Some(hdr) => hdr == expected,
        None => sfs_is_same_origin,
    }
}

/// Parses a SemVer string (`vX.Y.Z` or `X.Y.Z`, ignoring any prerelease/build suffix).
pub fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw.trim();
    let no_prefix = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    let core = no_prefix.split(&['-', '+'][..]).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

/// Returns `true` when `latest` parses as a strictly newer SemVer than `current`.
pub fn is_newer_version(current: &str, latest: &str) -> bool {
    matches!(
        (parse_semver(current), parse_semver(latest)),
        (Some(c), Some(l)) if l > c
    )
}

/// Extracts a named cookie value from an HTTP `Cookie` header.
pub fn extract_cookie<'a>(cookie_header: &'a str, name: &str) -> Option<&'a str> {
    for part in cookie_header.split(';') {
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        if k.trim() == name {
            let val = v.trim();
            if !val.is_empty() {
                return Some(val);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_PEPPER: &str = "test-pepper-value-at-least-16-bytes";

    #[test]
    fn normalizes_and_checks_scopes() {
        assert_eq!(
            normalize_scopes_csv("chat:write, commands,  chat:write im:write"),
            "chat:write,commands,im:write"
        );
        assert_eq!(
            missing_required_scopes(Some("commands")),
            vec!["chat:write", "im:write", "users:read", "users:read.email"]
        );
        assert!(missing_required_scopes(None).is_empty());
        assert!(missing_required_scopes(Some(
            "commands,chat:write,im:write,users:read,users:read.email,channels:read"
        ))
        .is_empty());

        assert!(has_dm_alert_scopes(None));
        assert!(!has_dm_alert_scopes(Some("commands,chat:write")));
        assert!(!has_dm_alert_scopes(Some("commands,im:write")));
        assert!(has_dm_alert_scopes(Some("commands,chat:write,im:write")));
    }

    #[test]
    fn evaluates_upgrade_state_and_summary() {
        let unknown = evaluate_upgrade(None, None);
        assert!(!unknown.needs_upgrade());
        assert!(!unknown.scopes_known);

        let missing = evaluate_upgrade(Some("commands"), Some(false));
        assert!(missing.needs_upgrade());
        assert!(missing.scopes_known);
        let summary = missing.short_slack_summary();
        assert!(summary.contains("`chat:write`"));
        assert!(summary.contains("`im:write`"));
        assert!(summary.contains("`users:read`"));
        assert!(summary.contains("`users:read.email`"));
        assert!(summary.contains("App Home disabled"));
        assert_eq!(missing.affected_features().len(), 4);

        let ok = evaluate_upgrade(
            Some("commands,chat:write,im:write,users:read,users:read.email"),
            Some(true),
        );
        assert!(!ok.needs_upgrade());
        assert!(ok.affected_features().is_empty());
    }

    #[test]
    fn checks_admin_user_allowlist() {
        assert_eq!(check_admin_allowlist(None, "U123"), None);
        assert_eq!(check_admin_allowlist(Some("   "), "U123"), None);
        assert_eq!(check_admin_allowlist(Some(" , , "), "U123"), None);
        assert_eq!(check_admin_allowlist(Some("U111, U222"), ""), Some(false));
        assert_eq!(check_admin_allowlist(None, ""), Some(false));
        assert_eq!(
            check_admin_allowlist(Some("U111, U222"), "U222"),
            Some(true)
        );
        assert_eq!(
            check_admin_allowlist(Some("U111, U222"), "U333"),
            Some(false)
        );

        assert!(!is_admin_user(None, "U123"));
        assert!(!is_admin_user(Some("   "), "U123"));
        assert!(!is_admin_user(Some(" , , "), "U123"));
        assert!(!is_admin_user(Some("U111, U222"), ""));
        assert!(is_admin_user(Some("U111, U222"), "U222"));
        assert!(!is_admin_user(Some("U111, U222"), "U333"));
    }

    #[test]
    fn parses_slack_user_workspace_admin_status_strictly() {
        use serde_json::json;

        assert!(parse_slack_user_is_workspace_admin(
            &json!({ "id": "U123", "is_admin": true }),
            "U123"
        ));
        assert!(parse_slack_user_is_workspace_admin(
            &json!({ "id": "U123", "is_owner": true }),
            "U123"
        ));
        assert!(parse_slack_user_is_workspace_admin(
            &json!({ "id": "U123", "is_primary_owner": true }),
            "U123"
        ));
        assert!(!parse_slack_user_is_workspace_admin(
            &json!({ "id": "U123", "is_admin": false, "is_owner": false }),
            "U123"
        ));
        assert!(!parse_slack_user_is_workspace_admin(
            &json!({ "id": "U123", "is_admin": true, "deleted": true }),
            "U123"
        ));
        assert!(!parse_slack_user_is_workspace_admin(
            &json!({ "id": "U123", "is_admin": true, "is_bot": true }),
            "U123"
        ));
        assert!(!parse_slack_user_is_workspace_admin(
            &json!({ "id": "U123", "is_admin": true, "is_restricted": true }),
            "U123"
        ));
        assert!(!parse_slack_user_is_workspace_admin(
            &json!({ "id": "U123", "is_admin": true, "is_ultra_restricted": true }),
            "U123"
        ));
        assert!(!parse_slack_user_is_workspace_admin(
            &json!({ "is_admin": true }),
            "U123"
        ));
        assert!(!parse_slack_user_is_workspace_admin(
            &json!({ "id": "U999", "is_admin": true }),
            "U123"
        ));
        assert!(!parse_slack_user_is_workspace_admin(
            &json!({ "id": "U123", "is_admin": true }),
            ""
        ));
    }

    #[test]
    fn signs_and_verifies_upgrade_token() {
        let now = 1_800_000_000;
        let tok = sign_upgrade_token(TEST_PEPPER, "T123", "U456", now).unwrap();
        let claims = verify_upgrade_token(TEST_PEPPER, &tok, now + 60).unwrap();
        assert_eq!(claims.team_id, "T123");
        assert_eq!(claims.user_id, "U456");
        assert_eq!(claims.exp, now + UPGRADE_TOKEN_TTL_SECS);

        assert!(verify_upgrade_token(TEST_PEPPER, &tok, now + UPGRADE_TOKEN_TTL_SECS).is_none());
        assert!(verify_upgrade_token("wrong-pepper-value-123456", &tok, now).is_none());
        let tampered = tok.replace("U456", "U999");
        assert!(verify_upgrade_token(TEST_PEPPER, &tampered, now).is_none());
        assert!(sign_upgrade_token(TEST_PEPPER, "T.BAD", "U456", now).is_none());

        let handoff = sign_upgrade_handoff_token(TEST_PEPPER, "T123", "U456", now).unwrap();
        let h_claims = verify_upgrade_handoff_token(TEST_PEPPER, &handoff, now + 60).unwrap();
        assert_eq!(h_claims.team_id, "T123");
        assert_eq!(h_claims.user_id, "U456");
        assert_eq!(h_claims.exp, now + UPGRADE_HANDOFF_TTL_SECS);
        assert!(verify_upgrade_handoff_token(
            TEST_PEPPER,
            &handoff,
            now + UPGRADE_HANDOFF_TTL_SECS
        )
        .is_none());
        // Domain separation between handoff and session tokens.
        assert!(verify_upgrade_token(TEST_PEPPER, &handoff, now + 10).is_none());
        assert!(verify_upgrade_handoff_token(TEST_PEPPER, &tok, now + 10).is_none());

        // Session-bound CSRF token.
        let csrf = derive_upgrade_csrf_token(TEST_PEPPER, &tok).unwrap();
        assert!(verify_upgrade_csrf_token(TEST_PEPPER, &tok, &csrf));
        assert!(!verify_upgrade_csrf_token(TEST_PEPPER, &handoff, &csrf));
        assert!(!verify_upgrade_csrf_token(
            "wrong-pepper-value-123456",
            &tok,
            &csrf
        ));
        assert!(!verify_upgrade_csrf_token(
            TEST_PEPPER,
            &tok,
            &format!("{csrf}0")
        ));
        assert!(!verify_upgrade_csrf_token(TEST_PEPPER, "", &csrf));
        assert!(derive_upgrade_csrf_token(TEST_PEPPER, "   ").is_none());
    }

    #[test]
    fn signs_and_verifies_oauth_state() {
        let now = 1_800_000_000;
        let nonce = [0xab; 16];
        let state = sign_oauth_state(TEST_PEPPER, nonce, "U456", now).unwrap();
        let claims = verify_oauth_state(TEST_PEPPER, &state, &state, now + 10).unwrap();
        assert_eq!(claims.user_id, "U456");
        assert_eq!(claims.exp, now + OAUTH_STATE_TTL_SECS);

        assert!(verify_oauth_state(TEST_PEPPER, &state, "different", now + 10).is_none());
        assert!(
            verify_oauth_state(TEST_PEPPER, &state, &state, now + OAUTH_STATE_TTL_SECS).is_none()
        );
        assert!(verify_oauth_state("other-pepper-value-999999", &state, &state, now).is_none());
    }

    #[test]
    fn builds_oauth_url_and_slack_app_links() {
        let url = build_oauth_authorize_url(
            "123.456",
            "https://example.workers.dev/oauth/callback",
            "state_val",
            Some("T0BC"),
        );
        assert!(url.starts_with("https://slack.com/oauth/v2/authorize?"));
        assert!(url.contains("client_id=123.456"));
        assert!(url.contains("team=T0BC"));
        assert!(url.contains("state=state_val"));
        assert!(url
            .contains("commands%2Cchat%3Awrite%2Cim%3Awrite%2Cusers%3Aread%2Cusers%3Aread.email"));

        assert_eq!(
            slack_app_manifest_url(Some("T0BCJDZ8Q"), Some("A0D0S3AL1CP")),
            "https://app.slack.com/app-settings/T0BCJDZ8Q/A0D0S3AL1CP/app-manifest"
        );
        assert_eq!(
            slack_app_manifest_url(None, Some("A0123ABCD")),
            "https://api.slack.com/apps/A0123ABCD/app-manifest"
        );
        assert_eq!(
            slack_app_manifest_url(Some("bad/team"), Some("invalid/path")),
            "https://api.slack.com/apps"
        );
        assert_eq!(
            slack_app_oauth_url(Some("T0BCJDZ8Q"), Some("A0D0S3AL1CP")),
            "https://app.slack.com/app-settings/T0BCJDZ8Q/A0D0S3AL1CP/oauth"
        );
        assert_eq!(
            slack_app_oauth_url(None, Some("A0123ABCD")),
            "https://api.slack.com/apps/A0123ABCD/oauth"
        );
        assert_eq!(
            slack_app_redirect_url(Some("A0123ABCD")).as_deref(),
            Some("https://slack.com/app_redirect?app=A0123ABCD")
        );
        assert_eq!(slack_app_redirect_url(None), None);

        assert_eq!(
            slack_app_general_url(Some("T0BCJDZ8Q"), Some("A0D0S3AL1CP")),
            "https://app.slack.com/app-settings/T0BCJDZ8Q/A0D0S3AL1CP/general"
        );
        assert_eq!(
            slack_app_general_url(None, Some("A0123ABCD")),
            "https://api.slack.com/apps/A0123ABCD/general"
        );
        assert_eq!(
            slack_app_general_url(Some("bad/team"), Some("bad/app")),
            "https://api.slack.com/apps"
        );

        assert_eq!(
            classify_slack_bot_icon_url("https://avatars.slack-edge.com/2026-12-31/123_72.png"),
            Some(true)
        );
        assert_eq!(
            classify_slack_bot_icon_url(
                "https://a.slack-edge.com/80588/img/plugins/app/bot_72.png"
            ),
            Some(false)
        );
        assert_eq!(
            classify_slack_bot_icon_url("https://example.com/custom.png"),
            None
        );
        assert_eq!(classify_slack_bot_icon_url("not-a-url"), None);
    }

    #[test]
    fn extracts_cookies_safely() {
        let hdr = "foo=bar; sm_upgrade_session=abc.def.ghi; baz=1";
        assert_eq!(
            extract_cookie(hdr, "sm_upgrade_session"),
            Some("abc.def.ghi")
        );
        assert_eq!(extract_cookie(hdr, "missing"), None);
        assert_eq!(extract_cookie("empty=", "empty"), None);
    }

    #[test]
    fn verifies_same_origin_post_headers() {
        let expected = "https://secretmessage.example.workers.dev";
        assert!(is_same_origin_post(
            expected,
            Some("same-origin"),
            Some("null")
        ));
        assert!(is_same_origin_post(
            expected,
            Some("same-origin"),
            Some(expected)
        ));
        assert!(is_same_origin_post(expected, None, Some(expected)));
        assert!(!is_same_origin_post(
            expected,
            Some("cross-site"),
            Some("null")
        ));
        assert!(!is_same_origin_post(expected, None, Some("null")));
        assert!(!is_same_origin_post(
            expected,
            Some("cross-site"),
            Some("https://evil.example")
        ));
        assert!(!is_same_origin_post(
            expected,
            Some("same-origin"),
            Some("https://evil.example")
        ));
        assert!(!is_same_origin_post(expected, None, None));
    }

    #[test]
    fn parses_and_compares_semver_tags() {
        assert_eq!(parse_semver("v0.3.1"), Some((0, 3, 1)));
        assert_eq!(parse_semver(" 1.2.3-rc.1+build "), Some((1, 2, 3)));
        assert_eq!(parse_semver("V0.10.0"), Some((0, 10, 0)));
        assert_eq!(parse_semver("0.3"), None);
        assert_eq!(parse_semver("not-a-version"), None);

        assert!(is_newer_version("0.3.0", "v0.3.1"));
        assert!(is_newer_version("0.3.1", "v0.4.0"));
        assert!(is_newer_version("0.9.0", "v0.10.0"));
        assert!(is_newer_version("0.9.9", "v1.0.0"));
        assert!(!is_newer_version("0.3.1", "v0.3.1"));
        assert!(!is_newer_version("0.4.0", "v0.3.9"));
        assert!(!is_newer_version("0.3.0", "latest"));
    }

    #[test]
    fn golden_upgrade_token_wire_compatibility() {
        let expected_tok =
            "1800001800.T123.U456.b6206e83a9721660cbd3388dd4f14f5924c36c861b25a71b66e01c2780564cb7";
        let expected_csrf = "a26cdc6f57ead8da921d9d1ca3ba6fdb54c0c45ca884ee62391ca71a17a14bb6";
        let expected_state = "1800000600.abababababababababababababababab.U456.ba32495ae37df4c87a66004898167b7cbffbb961785f36cf511ecc233ef60f02";

        let tok = sign_upgrade_token(TEST_PEPPER, "T123", "U456", 1_800_000_000).unwrap();
        assert_eq!(tok, expected_tok);
        assert_eq!(
            derive_upgrade_csrf_token(TEST_PEPPER, &tok).as_deref(),
            Some(expected_csrf)
        );
        assert_eq!(
            sign_oauth_state(TEST_PEPPER, [0xab; 16], "U456", 1_800_000_000).as_deref(),
            Some(expected_state)
        );
    }
}
