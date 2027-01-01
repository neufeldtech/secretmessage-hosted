use crate::crypto::MAX_SECRET_CHARS;
use crate::expiry::{
    default_expiry, validate_expiry_timestamp, ExpiryError, MAX_EXPIRY_DAYS, SECS_PER_DAY,
};
use serde::de::{self, Deserializer, Unexpected, Visitor};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::fmt;
use thiserror::Error;
use url::Url;

pub const MAX_API_LABEL_CHARS: usize = 140;
pub const MAX_API_TOKEN_NAME_CHARS: usize = 80;
pub const MAX_CHANNEL_NAME_CHARS: usize = 80;
pub const MAX_API_TOKEN_LEN: usize = 256;
pub const MAX_API_TOKEN_ALLOWED_TARGETS: usize = 50;
pub const MAX_API_TOKEN_EXPIRY_DAYS: i64 = 3650;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeliveryTarget {
    Channel(String),
    User(String),
    Email(String),
    WebLink,
}

fn deserialize_opt_lenient_bool<'de, D>(deserializer: D) -> Result<Option<bool>, D::Error>
where
    D: Deserializer<'de>,
{
    struct OptLenientBoolVisitor;

    impl<'de> Visitor<'de> for OptLenientBoolVisitor {
        type Value = Option<bool>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a boolean, 0/1, null, or string such as \"true\" or \"false\"")
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
            Ok(Some(v))
        }

        fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            match v {
                0 => Ok(Some(false)),
                1 => Ok(Some(true)),
                _ => Err(de::Error::invalid_value(Unexpected::Unsigned(v), &self)),
            }
        }

        fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            match v {
                0 => Ok(Some(false)),
                1 => Ok(Some(true)),
                _ => Err(de::Error::invalid_value(Unexpected::Signed(v), &self)),
            }
        }

        fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            match v.trim().to_ascii_lowercase().as_str() {
                "" => Ok(None),
                "true" | "1" | "yes" => Ok(Some(true)),
                "false" | "0" | "no" => Ok(Some(false)),
                _ => Err(de::Error::invalid_value(Unexpected::Str(v), &self)),
            }
        }
    }

    deserializer.deserialize_any(OptLenientBoolVisitor)
}

fn deserialize_opt_lenient_i64<'de, D>(deserializer: D) -> Result<Option<i64>, D::Error>
where
    D: Deserializer<'de>,
{
    struct OptLenientI64Visitor;

    impl<'de> Visitor<'de> for OptLenientI64Visitor {
        type Value = Option<i64>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("an integer, integer string, or null")
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
            Ok(Some(v))
        }

        fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            i64::try_from(v)
                .map(Some)
                .map_err(|_| de::Error::invalid_value(Unexpected::Unsigned(v), &self))
        }

        fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            let trimmed = v.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            trimmed
                .parse::<i64>()
                .map(Some)
                .map_err(|_| de::Error::invalid_value(Unexpected::Str(v), &self))
        }
    }

    deserializer.deserialize_any(OptLenientI64Visitor)
}

/// Request body accepted by `POST /api/v1/secrets`.
///
/// Sender attribution is always derived from the authenticated API token name
/// in D1, so any caller-supplied sender fields are ignored.
#[derive(Debug, Clone, Deserialize)]
pub struct CreateSecretRequest {
    pub secret: String,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub channel: Option<String>,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_lenient_bool")]
    pub link: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_opt_lenient_i64")]
    pub expires_in_seconds: Option<i64>,
    #[serde(default, deserialize_with = "deserialize_opt_lenient_i64")]
    pub expires_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedCreateSecretRequest {
    pub secret: String,
    pub label: Option<String>,
    pub target: DeliveryTarget,
    pub expires_at: i64,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ApiValidationError {
    #[error("Field 'secret' cannot be empty.")]
    EmptySecret,
    #[error("Field 'secret' exceeds maximum length of {max} characters.")]
    SecretTooLong { max: usize },
    #[error(
        "Field 'label' must be at most {max} characters and cannot contain control characters."
    )]
    InvalidLabel { max: usize },
    #[error("Token name must be 1 to {max} characters and cannot contain control characters.")]
    InvalidTokenName { max: usize },
    #[error("Provide exactly one delivery target: 'channel', 'user', 'email', or 'link': true.")]
    MissingTarget,
    #[error(
        "Provide only one delivery target among 'channel', 'user', 'email', and 'link': true."
    )]
    MultipleTargets,
    #[error("Field 'channel' must be a Slack channel ID starting with 'C' or 'G' (recommended) or a lowercase channel name (e.g. '#ops-alerts').")]
    InvalidChannel,
    #[error("Field 'user' must be a Slack user ID starting with 'U' or 'W'.")]
    InvalidUser,
    #[error("Field 'email' must be a valid email address.")]
    InvalidEmail,
    #[error("Specify either 'expires_in_seconds' or 'expires_at', not both.")]
    ConflictingExpiry,
    #[error("{0}")]
    InvalidExpiry(String),
    #[error(
        "Allowed delivery modes must be a comma-separated subset of: channel, user, email, link."
    )]
    InvalidAllowedModes,
    #[error("Allowed targets must be a comma-separated list of up to {max} Slack channel IDs (C/G...), channel names (#name), user IDs (U/W...), or email addresses.")]
    InvalidAllowedTargets { max: usize },
    #[error("Token expiry must be between 1 and {max_days} days.")]
    InvalidTokenExpiry { max_days: i64 },
}

impl ApiValidationError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::EmptySecret => "empty_secret",
            Self::SecretTooLong { .. } => "secret_too_long",
            Self::InvalidLabel { .. } => "invalid_label",
            Self::InvalidTokenName { .. } => "invalid_token_name",
            Self::MissingTarget => "missing_target",
            Self::MultipleTargets => "multiple_targets",
            Self::InvalidChannel => "invalid_channel",
            Self::InvalidUser => "invalid_user",
            Self::InvalidEmail => "invalid_email",
            Self::ConflictingExpiry => "conflicting_expiry",
            Self::InvalidExpiry(_) => "invalid_expiry",
            Self::InvalidAllowedModes => "invalid_allowed_modes",
            Self::InvalidAllowedTargets { .. } => "invalid_allowed_targets",
            Self::InvalidTokenExpiry { .. } => "invalid_token_expiry",
        }
    }
}

/// Extracts a valid bearer token from an HTTP `Authorization` header.
pub fn extract_bearer_token(auth_header: Option<&str>) -> Option<&str> {
    let header = auth_header?.trim();
    if header.len() < 7 || !header[..7].eq_ignore_ascii_case("bearer ") {
        return None;
    }
    let token = header[7..].trim();
    if token.is_empty() || token.len() > MAX_API_TOKEN_LEN {
        return None;
    }
    if token
        .chars()
        .any(|c| c.is_ascii_control() || c.is_whitespace())
    {
        return None;
    }
    Some(token)
}

fn non_empty_trimmed(raw: Option<String>) -> Option<String> {
    raw.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn is_slack_id(value: &str, allowed_prefixes: &[char]) -> bool {
    let len = value.len();
    if !(9..=20).contains(&len) {
        return false;
    }
    let Some(first) = value.chars().next() else {
        return false;
    };
    allowed_prefixes.contains(&first)
        && value
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
}

fn normalize_channel_target(value: &str) -> Option<String> {
    if is_slack_id(value, &['C', 'G']) {
        return Some(value.to_string());
    }
    let name = value.strip_prefix('#').unwrap_or(value);
    if !(1..=MAX_CHANNEL_NAME_CHARS).contains(&name.len()) {
        return None;
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return None;
    }
    Some(format!("#{name}"))
}

fn is_valid_email(value: &str) -> bool {
    if value.len() > 254
        || value
            .chars()
            .any(|c| c.is_ascii_control() || c.is_whitespace())
    {
        return false;
    }
    let mut parts = value.split('@');
    let (Some(local), Some(domain), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
}

/// Validates an optional non-secret display label (shared by REST API and Slack modal).
pub fn validate_label(raw: Option<String>) -> Result<Option<String>, ApiValidationError> {
    match non_empty_trimmed(raw) {
        None => Ok(None),
        Some(l) => {
            if l.chars().count() > MAX_API_LABEL_CHARS || l.chars().any(|c| c.is_control()) {
                return Err(ApiValidationError::InvalidLabel {
                    max: MAX_API_LABEL_CHARS,
                });
            }
            Ok(Some(l))
        }
    }
}

/// Validates and normalizes a REST API create-secret request.
pub fn validate_create_secret_request(
    req: CreateSecretRequest,
    now_unix_secs: i64,
) -> Result<ValidatedCreateSecretRequest, ApiValidationError> {
    if req.secret.trim().is_empty() {
        return Err(ApiValidationError::EmptySecret);
    }
    if req.secret.chars().count() > MAX_SECRET_CHARS {
        return Err(ApiValidationError::SecretTooLong {
            max: MAX_SECRET_CHARS,
        });
    }

    let label = validate_label(req.label)?;

    let channel = non_empty_trimmed(req.channel);
    let user = non_empty_trimmed(req.user);
    let email = non_empty_trimmed(req.email);
    let web_link = req.link == Some(true);

    let target = match (channel, user, email, web_link) {
        (None, None, None, false) => return Err(ApiValidationError::MissingTarget),
        (Some(c), None, None, false) => {
            let normalized =
                normalize_channel_target(&c).ok_or(ApiValidationError::InvalidChannel)?;
            DeliveryTarget::Channel(normalized)
        }
        (None, Some(u), None, false) => {
            if !is_slack_id(&u, &['U', 'W']) {
                return Err(ApiValidationError::InvalidUser);
            }
            DeliveryTarget::User(u)
        }
        (None, None, Some(e), false) => {
            if !is_valid_email(&e) {
                return Err(ApiValidationError::InvalidEmail);
            }
            DeliveryTarget::Email(e)
        }
        (None, None, None, true) => DeliveryTarget::WebLink,
        _ => return Err(ApiValidationError::MultipleTargets),
    };

    let expires_at = match (req.expires_in_seconds, req.expires_at) {
        (Some(_), Some(_)) => return Err(ApiValidationError::ConflictingExpiry),
        (Some(secs), None) => {
            if secs <= 0 {
                return Err(ApiValidationError::InvalidExpiry(
                    ExpiryError::InPast.to_string(),
                ));
            }
            let ts = now_unix_secs.checked_add(secs).ok_or_else(|| {
                ApiValidationError::InvalidExpiry(
                    ExpiryError::TooFarInFuture {
                        max_days: MAX_EXPIRY_DAYS,
                    }
                    .to_string(),
                )
            })?;
            validate_expiry_timestamp(ts, now_unix_secs)
                .map_err(|e| ApiValidationError::InvalidExpiry(e.to_string()))?
        }
        (None, Some(ts)) => validate_expiry_timestamp(ts, now_unix_secs)
            .map_err(|e| ApiValidationError::InvalidExpiry(e.to_string()))?,
        (None, None) => default_expiry(now_unix_secs),
    };

    Ok(ValidatedCreateSecretRequest {
        secret: req.secret,
        label,
        target,
        expires_at,
    })
}

/// Validates a REST API token display name (trimmed, 1..=80 chars, no control characters).
pub fn validate_api_token_name(raw: &str) -> Result<String, ApiValidationError> {
    let trimmed = raw.trim();
    let count = trimmed.chars().count();
    if count == 0 || count > MAX_API_TOKEN_NAME_CHARS || trimmed.chars().any(|c| c.is_control()) {
        return Err(ApiValidationError::InvalidTokenName {
            max: MAX_API_TOKEN_NAME_CHARS,
        });
    }
    Ok(trimmed.to_string())
}

/// Validates a REST API token ID (`tok_...`).
pub fn is_valid_api_token_id(token_id: &str) -> bool {
    token_id.starts_with("tok_")
        && (5..=64).contains(&token_id.len())
        && token_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Validates that a secret `id_hash` path parameter is a 64-character hex SHA-256 digest.
pub fn is_valid_id_hash(id_hash: &str) -> bool {
    id_hash.len() == 64 && id_hash.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Validates that a URL-safe base64 `secret_id` token has safe length and alphabet.
pub fn is_valid_secret_id(secret_id: &str) -> bool {
    let len = secret_id.len();
    (16..=128).contains(&len)
        && secret_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Validates and normalizes optional comma-separated API token delivery modes.
pub fn normalize_allowed_modes(raw: Option<&str>) -> Result<Option<String>, ApiValidationError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let mut modes = BTreeSet::new();
    for part in raw.split(',') {
        let item = part.trim();
        if item.is_empty() {
            continue;
        }
        let canonical = match item.to_ascii_lowercase().as_str() {
            "channel" => "channel",
            "user" => "user",
            "email" => "email",
            "link" => "link",
            _ => return Err(ApiValidationError::InvalidAllowedModes),
        };
        modes.insert(canonical);
    }
    if modes.is_empty() {
        return Ok(None);
    }
    Ok(Some(modes.into_iter().collect::<Vec<_>>().join(",")))
}

/// Validates and normalizes optional comma/newline-separated allowed Slack targets.
pub fn normalize_allowed_targets(raw: Option<&str>) -> Result<Option<String>, ApiValidationError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let mut targets = BTreeSet::new();
    for part in raw.split([',', '\n', '\r']) {
        let item = part.trim();
        if item.is_empty() {
            continue;
        }
        let normalized = if is_slack_id(item, &['C', 'G']) || is_slack_id(item, &['U', 'W']) {
            item.to_string()
        } else if is_valid_email(item) {
            item.to_ascii_lowercase()
        } else if let Some(ch) = normalize_channel_target(item) {
            ch
        } else {
            return Err(ApiValidationError::InvalidAllowedTargets {
                max: MAX_API_TOKEN_ALLOWED_TARGETS,
            });
        };
        targets.insert(normalized);
        if targets.len() > MAX_API_TOKEN_ALLOWED_TARGETS {
            return Err(ApiValidationError::InvalidAllowedTargets {
                max: MAX_API_TOKEN_ALLOWED_TARGETS,
            });
        }
    }
    if targets.is_empty() {
        return Ok(None);
    }
    Ok(Some(targets.into_iter().collect::<Vec<_>>().join(",")))
}

/// Computes an API token expiration timestamp from a positive day count.
pub fn parse_api_token_expiry_days(
    days: i64,
    now_unix_secs: i64,
) -> Result<i64, ApiValidationError> {
    if !(1..=MAX_API_TOKEN_EXPIRY_DAYS).contains(&days) {
        return Err(ApiValidationError::InvalidTokenExpiry {
            max_days: MAX_API_TOKEN_EXPIRY_DAYS,
        });
    }
    days.checked_mul(SECS_PER_DAY)
        .and_then(|secs| now_unix_secs.checked_add(secs))
        .ok_or(ApiValidationError::InvalidTokenExpiry {
            max_days: MAX_API_TOKEN_EXPIRY_DAYS,
        })
}

/// Returns whether a delivery target is permitted by an API token's mode and target scopes.
pub fn is_delivery_target_permitted(
    target: &DeliveryTarget,
    allowed_modes: Option<&str>,
    allowed_targets: Option<&str>,
) -> bool {
    let mode = match target {
        DeliveryTarget::Channel(_) => "channel",
        DeliveryTarget::User(_) => "user",
        DeliveryTarget::Email(_) => "email",
        DeliveryTarget::WebLink => "link",
    };

    let modes: Vec<&str> = allowed_modes
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    if !modes.is_empty() && !modes.iter().any(|m| m.eq_ignore_ascii_case(mode)) {
        return false;
    }

    let targets: Vec<&str> = allowed_targets
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    if !targets.is_empty() {
        return match target {
            DeliveryTarget::Channel(ch) => targets.contains(&ch.as_str()),
            DeliveryTarget::User(uid) => targets.contains(&uid.as_str()),
            DeliveryTarget::Email(email) => targets.iter().any(|t| t.eq_ignore_ascii_case(email)),
            DeliveryTarget::WebLink => modes.iter().any(|m| m.eq_ignore_ascii_case("link")),
        };
    }

    true
}

/// Formats a compact human-readable scope summary for UI display.
pub fn format_api_token_scope_summary(
    allowed_modes: Option<&str>,
    allowed_targets: Option<&str>,
) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(modes) = allowed_modes.map(str::trim).filter(|s| !s.is_empty()) {
        let joined = modes
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(", ");
        if !joined.is_empty() {
            parts.push(format!("Modes: {joined}"));
        }
    }
    if let Some(raw_targets) = allowed_targets.map(str::trim).filter(|s| !s.is_empty()) {
        let list: Vec<&str> = raw_targets
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if !list.is_empty() {
            let preview = list.iter().take(3).copied().collect::<Vec<_>>().join(", ");
            if list.len() > 3 {
                parts.push(format!("Targets: {preview} (+{} more)", list.len() - 3));
            } else {
                parts.push(format!("Targets: {preview}"));
            }
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" · "))
    }
}

/// Builds Slack's `users.lookupByEmail` URL with safe query-parameter encoding.
pub fn build_lookup_by_email_url(email: &str) -> String {
    Url::parse_with_params(
        "https://slack.com/api/users.lookupByEmail",
        &[("email", email)],
    )
    .expect("static Slack API URL is valid")
    .to_string()
}

/// Builds Slack's `bots.info` URL with safe query-parameter encoding.
pub fn build_bots_info_url(bot_id: &str) -> String {
    Url::parse_with_params("https://slack.com/api/bots.info", &[("bot", bot_id)])
        .expect("static Slack API URL is valid")
        .to_string()
}

/// Builds Slack's `users.info` URL with safe query-parameter encoding.
pub fn build_users_info_url(user_id: &str) -> String {
    Url::parse_with_params("https://slack.com/api/users.info", &[("user", user_id)])
        .expect("static Slack API URL is valid")
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::expiry::SECS_PER_DAY;

    const NOW: i64 = 1_798_676_000;

    fn base_req() -> CreateSecretRequest {
        CreateSecretRequest {
            secret: "hunter2".to_string(),
            label: None,
            channel: Some("C0123ABCD".to_string()),
            user: None,
            email: None,
            link: None,
            expires_in_seconds: None,
            expires_at: None,
        }
    }

    #[test]
    fn extracts_bearer_token_strictly() {
        assert_eq!(
            extract_bearer_token(Some("Bearer sm_abc123")),
            Some("sm_abc123")
        );
        assert_eq!(
            extract_bearer_token(Some("bearer   sm_abc123  ")),
            Some("sm_abc123")
        );
        assert_eq!(extract_bearer_token(None), None);
        assert_eq!(extract_bearer_token(Some("Basic sm_abc123")), None);
        assert_eq!(extract_bearer_token(Some("Bearer ")), None);
        assert_eq!(extract_bearer_token(Some("Bearer has space")), None);
        assert_eq!(extract_bearer_token(Some("Bearer bad\ntoken")), None);
        let too_long = format!("Bearer {}", "a".repeat(MAX_API_TOKEN_LEN + 1));
        assert_eq!(extract_bearer_token(Some(&too_long)), None);
    }

    #[test]
    fn validates_targets_and_rejects_id_smuggling() {
        let ch = validate_create_secret_request(base_req(), NOW).unwrap();
        assert_eq!(ch.target, DeliveryTarget::Channel("C0123ABCD".into()));
        assert_eq!(ch.expires_at, default_expiry(NOW));

        let mut group = base_req();
        group.channel = Some("G0123ABCD9".into());
        assert_eq!(
            validate_create_secret_request(group, NOW).unwrap().target,
            DeliveryTarget::Channel("G0123ABCD9".into())
        );

        let mut user = base_req();
        user.channel = None;
        user.user = Some("U0123ABCD".into());
        assert_eq!(
            validate_create_secret_request(user, NOW).unwrap().target,
            DeliveryTarget::User("U0123ABCD".into())
        );

        let mut email = base_req();
        email.channel = None;
        email.email = Some("alex@example.com".into());
        assert_eq!(
            validate_create_secret_request(email, NOW).unwrap().target,
            DeliveryTarget::Email("alex@example.com".into())
        );

        // Plain lowercase channel names are normalized with a leading `#`.
        let mut named_hash = base_req();
        named_hash.channel = Some("#ops-alerts".into());
        assert_eq!(
            validate_create_secret_request(named_hash, NOW)
                .unwrap()
                .target,
            DeliveryTarget::Channel("#ops-alerts".into())
        );

        let mut named_bare = base_req();
        named_bare.channel = Some("ops_alerts".into());
        assert_eq!(
            validate_create_secret_request(named_bare, NOW)
                .unwrap()
                .target,
            DeliveryTarget::Channel("#ops_alerts".into())
        );

        // User or DM IDs and malformed channel names are rejected.
        for bad in [
            "U0123ABCD",
            "D0123ABCD",
            "@alice",
            "#Upper",
            "##double",
            "#",
            "has space",
        ] {
            let mut req = base_req();
            req.channel = Some(bad.into());
            assert_eq!(
                validate_create_secret_request(req, NOW).unwrap_err(),
                ApiValidationError::InvalidChannel,
                "expected {bad:?} to be rejected"
            );
        }
        let mut too_long_name = base_req();
        too_long_name.channel = Some("a".repeat(MAX_CHANNEL_NAME_CHARS + 1));
        assert_eq!(
            validate_create_secret_request(too_long_name, NOW).unwrap_err(),
            ApiValidationError::InvalidChannel
        );

        // Exclusivity and presence.
        let mut none = base_req();
        none.channel = None;
        assert_eq!(
            validate_create_secret_request(none, NOW).unwrap_err(),
            ApiValidationError::MissingTarget
        );

        let mut both = base_req();
        both.user = Some("U0123ABCD".into());
        assert_eq!(
            validate_create_secret_request(both, NOW).unwrap_err(),
            ApiValidationError::MultipleTargets
        );

        let mut bad_email = base_req();
        bad_email.channel = None;
        bad_email.email = Some("not-an-email".into());
        assert_eq!(
            validate_create_secret_request(bad_email, NOW).unwrap_err(),
            ApiValidationError::InvalidEmail
        );
    }

    #[test]
    fn validates_expiry_and_label_bounds() {
        let mut in_secs = base_req();
        in_secs.label = Some("  Staging DB password  ".into());
        in_secs.expires_in_seconds = Some(3600);
        let ok = validate_create_secret_request(in_secs, NOW).unwrap();
        assert_eq!(ok.label.as_deref(), Some("Staging DB password"));
        assert_eq!(ok.expires_at, NOW + 3600);

        let mut conflict = base_req();
        conflict.expires_in_seconds = Some(3600);
        conflict.expires_at = Some(NOW + 7200);
        assert_eq!(
            validate_create_secret_request(conflict, NOW).unwrap_err(),
            ApiValidationError::ConflictingExpiry
        );

        let mut too_far = base_req();
        too_far.expires_in_seconds = Some(MAX_EXPIRY_DAYS * SECS_PER_DAY + 1);
        assert_eq!(
            validate_create_secret_request(too_far, NOW)
                .unwrap_err()
                .code(),
            "invalid_expiry"
        );

        let mut zero_secs = base_req();
        zero_secs.expires_in_seconds = Some(0);
        assert_eq!(
            validate_create_secret_request(zero_secs, NOW)
                .unwrap_err()
                .code(),
            "invalid_expiry"
        );

        let mut bad_label = base_req();
        bad_label.label = Some("line1\nline2".into());
        assert_eq!(
            validate_create_secret_request(bad_label, NOW)
                .unwrap_err()
                .code(),
            "invalid_label"
        );

        let mut long_label = base_req();
        long_label.label = Some("x".repeat(MAX_API_LABEL_CHARS + 1));
        assert_eq!(
            validate_create_secret_request(long_label, NOW)
                .unwrap_err()
                .code(),
            "invalid_label"
        );
    }

    #[test]
    fn validates_id_hash_and_encodes_email_lookup_url() {
        assert!(is_valid_id_hash(&"a".repeat(64)));
        assert!(is_valid_id_hash(
            &"0123456789abcdefABCDEF"
                .chars()
                .cycle()
                .take(64)
                .collect::<String>()
        ));
        assert!(!is_valid_id_hash(&"a".repeat(63)));
        assert!(!is_valid_id_hash(&"z".repeat(64)));

        let url = build_lookup_by_email_url("alice+ops@example.com");
        assert_eq!(
            url,
            "https://slack.com/api/users.lookupByEmail?email=alice%2Bops%40example.com"
        );
        assert_eq!(
            build_bots_info_url("B0123ABCD"),
            "https://slack.com/api/bots.info?bot=B0123ABCD"
        );
        assert_eq!(
            build_users_info_url("U0123ABCD"),
            "https://slack.com/api/users.info?user=U0123ABCD"
        );
        assert_eq!(
            build_users_info_url("U01&extra=1"),
            "https://slack.com/api/users.info?user=U01%26extra%3D1"
        );
    }

    #[test]
    fn validates_web_link_target_and_secret_id() {
        let mut link_only = base_req();
        link_only.channel = None;
        link_only.link = Some(true);
        assert_eq!(
            validate_create_secret_request(link_only, NOW)
                .unwrap()
                .target,
            DeliveryTarget::WebLink
        );

        let mut link_false_with_channel = base_req();
        link_false_with_channel.link = Some(false);
        assert_eq!(
            validate_create_secret_request(link_false_with_channel, NOW)
                .unwrap()
                .target,
            DeliveryTarget::Channel("C0123ABCD".into())
        );

        let mut conflict = base_req();
        conflict.link = Some(true);
        assert_eq!(
            validate_create_secret_request(conflict, NOW).unwrap_err(),
            ApiValidationError::MultipleTargets
        );

        assert!(is_valid_secret_id(&"aB0-_".repeat(8)));
        assert!(!is_valid_secret_id("short"));
        assert!(!is_valid_secret_id(&"a".repeat(129)));
        assert!(!is_valid_secret_id("bad+chars/here=123456"));
        assert_eq!(validate_label(Some("  ".into())).unwrap(), None);
        assert_eq!(
            validate_label(Some("  DB key ".into())).unwrap(),
            Some("DB key".into())
        );
    }

    #[test]
    fn validates_api_token_name_and_id() {
        assert_eq!(
            validate_api_token_name("  GitHub Actions  ").unwrap(),
            "GitHub Actions"
        );
        assert_eq!(
            validate_api_token_name("   ").unwrap_err().code(),
            "invalid_token_name"
        );
        assert_eq!(
            validate_api_token_name("bad\nname").unwrap_err().code(),
            "invalid_token_name"
        );
        let max_ok = "a".repeat(MAX_API_TOKEN_NAME_CHARS);
        assert_eq!(validate_api_token_name(&max_ok).unwrap(), max_ok);
        let too_long = "a".repeat(MAX_API_TOKEN_NAME_CHARS + 1);
        assert_eq!(
            validate_api_token_name(&too_long).unwrap_err().code(),
            "invalid_token_name"
        );

        assert!(is_valid_api_token_id("tok_0123456789abcdef"));
        assert!(is_valid_api_token_id("tok_a-b_c"));
        assert!(!is_valid_api_token_id("tok_"));
        assert!(!is_valid_api_token_id("bad_0123456789abcdef"));
        assert!(!is_valid_api_token_id(&format!("tok_{}", "a".repeat(61))));
        assert!(!is_valid_api_token_id("tok_bad space"));
    }

    #[test]
    fn normalizes_api_token_modes_targets_and_expiry() {
        assert_eq!(normalize_allowed_modes(None).unwrap(), None);
        assert_eq!(normalize_allowed_modes(Some(" ,  ")).unwrap(), None);
        assert_eq!(
            normalize_allowed_modes(Some("User, channel, link, USER")).unwrap(),
            Some("channel,link,user".to_string())
        );
        assert_eq!(
            normalize_allowed_modes(Some("dm")).unwrap_err().code(),
            "invalid_allowed_modes"
        );

        assert_eq!(normalize_allowed_targets(None).unwrap(), None);
        assert_eq!(normalize_allowed_targets(Some(" ,\n ")).unwrap(), None);
        assert_eq!(
            normalize_allowed_targets(Some(
                "C0123ABCD, #ops-alerts\nops_backup, U0123ABCD, Alice@Example.COM, alice@example.com"
            ))
            .unwrap(),
            Some("#ops-alerts,#ops_backup,C0123ABCD,U0123ABCD,alice@example.com".to_string())
        );
        for bad in ["D0123ABCD", "@alice", "#Upper", "has space", "##dup"] {
            assert_eq!(
                normalize_allowed_targets(Some(bad)).unwrap_err().code(),
                "invalid_allowed_targets",
                "expected {bad:?} to fail"
            );
        }
        let too_many = (0..=MAX_API_TOKEN_ALLOWED_TARGETS)
            .map(|i| format!("ch-{i}"))
            .collect::<Vec<_>>()
            .join(",");
        assert_eq!(
            normalize_allowed_targets(Some(&too_many))
                .unwrap_err()
                .code(),
            "invalid_allowed_targets"
        );

        assert_eq!(
            parse_api_token_expiry_days(30, NOW).unwrap(),
            NOW + 30 * SECS_PER_DAY
        );
        assert_eq!(
            parse_api_token_expiry_days(0, NOW).unwrap_err().code(),
            "invalid_token_expiry"
        );
        assert_eq!(
            parse_api_token_expiry_days(-5, NOW).unwrap_err().code(),
            "invalid_token_expiry"
        );
        assert_eq!(
            parse_api_token_expiry_days(MAX_API_TOKEN_EXPIRY_DAYS + 1, NOW)
                .unwrap_err()
                .code(),
            "invalid_token_expiry"
        );
    }

    #[test]
    fn enforces_api_token_scope_and_formats_summary() {
        let ch = DeliveryTarget::Channel("C0123ABCD".into());
        let other_ch = DeliveryTarget::Channel("#random".into());
        let user = DeliveryTarget::User("U0123ABCD".into());
        let email = DeliveryTarget::Email("Alice@Example.com".into());
        let link = DeliveryTarget::WebLink;

        assert!(is_delivery_target_permitted(&ch, None, None));
        assert!(is_delivery_target_permitted(&link, None, None));

        assert!(is_delivery_target_permitted(&link, Some("link"), None));
        assert!(!is_delivery_target_permitted(&ch, Some("link"), None));
        assert!(is_delivery_target_permitted(
            &email,
            Some("user,email"),
            None
        ));
        assert!(!is_delivery_target_permitted(&ch, Some("user,email"), None));

        // Target-only scope blocks WebLink to avoid bypassing allowlists.
        assert!(!is_delivery_target_permitted(
            &link,
            None,
            Some("C0123ABCD")
        ));
        assert!(is_delivery_target_permitted(&ch, None, Some("C0123ABCD")));
        assert!(!is_delivery_target_permitted(
            &other_ch,
            None,
            Some("C0123ABCD")
        ));
        assert!(is_delivery_target_permitted(
            &email,
            None,
            Some("alice@example.com")
        ));
        assert!(!is_delivery_target_permitted(
            &user,
            None,
            Some("alice@example.com")
        ));

        // Explicitly including `link` in modes alongside targets permits web links too.
        assert!(is_delivery_target_permitted(
            &link,
            Some("channel,link"),
            Some("C0123ABCD")
        ));
        assert!(is_delivery_target_permitted(
            &ch,
            Some("channel,link"),
            Some("C0123ABCD")
        ));
        assert!(!is_delivery_target_permitted(
            &other_ch,
            Some("channel,link"),
            Some("C0123ABCD")
        ));

        assert_eq!(format_api_token_scope_summary(None, None), None);
        assert_eq!(
            format_api_token_scope_summary(Some("channel,link"), None).as_deref(),
            Some("Modes: channel, link")
        );
        assert_eq!(
            format_api_token_scope_summary(Some("channel"), Some("#a,#b,#c,#d,C0123ABCD"))
                .as_deref(),
            Some("Modes: channel · Targets: #a, #b, #c (+2 more)")
        );
    }

    #[test]
    fn deserializes_lenient_link_and_expiry_fields() {
        let parse = |json: &str| serde_json::from_str::<CreateSecretRequest>(json);

        // Omitted / null / native bool
        assert_eq!(parse(r#"{"secret":"x"}"#).unwrap().link, None);
        assert_eq!(parse(r#"{"secret":"x","link":null}"#).unwrap().link, None);
        assert_eq!(
            parse(r#"{"secret":"x","link":true}"#).unwrap().link,
            Some(true)
        );
        assert_eq!(
            parse(r#"{"secret":"x","link":false}"#).unwrap().link,
            Some(false)
        );

        // Lenient truthy values
        for raw in [
            r#"{"secret":"x","link":"true"}"#,
            r#"{"secret":"x","link":" TRUE "}"#,
            r#"{"secret":"x","link":"yes"}"#,
            r#"{"secret":"x","link":"1"}"#,
            r#"{"secret":"x","link":1}"#,
        ] {
            assert_eq!(parse(raw).unwrap().link, Some(true), "raw={raw}");
        }

        // Lenient falsy values
        for raw in [
            r#"{"secret":"x","link":"false"}"#,
            r#"{"secret":"x","link":"NO"}"#,
            r#"{"secret":"x","link":"0"}"#,
            r#"{"secret":"x","link":0}"#,
        ] {
            assert_eq!(parse(raw).unwrap().link, Some(false), "raw={raw}");
        }

        // Empty string treated as None
        assert_eq!(parse(r#"{"secret":"x","link":""}"#).unwrap().link, None);

        // Invalid link values fail deserialization
        for bad in [
            r#"{"secret":"x","link":"maybe"}"#,
            r#"{"secret":"x","link":2}"#,
            r#"{"secret":"x","link":[]}"#,
        ] {
            assert!(parse(bad).is_err(), "expected error for {bad}");
        }

        // Lenient integer fields
        assert_eq!(
            parse(r#"{"secret":"x","expires_in_seconds":"3600"}"#)
                .unwrap()
                .expires_in_seconds,
            Some(3600)
        );
        assert_eq!(
            parse(r#"{"secret":"x","expires_in_seconds":" 60 "}"#)
                .unwrap()
                .expires_in_seconds,
            Some(60)
        );
        assert_eq!(
            parse(r#"{"secret":"x","expires_in_seconds":""}"#)
                .unwrap()
                .expires_in_seconds,
            None
        );
        assert_eq!(
            parse(r#"{"secret":"x","expires_at":"1798679600"}"#)
                .unwrap()
                .expires_at,
            Some(1_798_679_600)
        );

        for bad in [
            r#"{"secret":"x","expires_in_seconds":"abc"}"#,
            r#"{"secret":"x","expires_in_seconds":12.5}"#,
            r#"{"secret":"x","expires_at":true}"#,
        ] {
            assert!(parse(bad).is_err(), "expected error for {bad}");
        }

        // End-to-end stringified JSON -> validated WebLink request
        let parsed =
            parse(r#"{"secret":"hunter2","link":"true","expires_in_seconds":"3600"}"#).unwrap();
        let validated = validate_create_secret_request(parsed, NOW).unwrap();
        assert_eq!(validated.target, DeliveryTarget::WebLink);
        assert_eq!(validated.expires_at, NOW + 3600);
    }
}
