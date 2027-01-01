use crate::crypto::MAX_SECRET_CHARS;
use crate::expiry::{default_expiry, validate_expiry_timestamp, ExpiryError, MAX_EXPIRY_DAYS};
use serde::Deserialize;
use thiserror::Error;
use url::Url;

pub const MAX_API_LABEL_CHARS: usize = 140;
pub const MAX_API_TOKEN_NAME_CHARS: usize = 80;
pub const MAX_CHANNEL_NAME_CHARS: usize = 80;
pub const MAX_API_TOKEN_LEN: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeliveryTarget {
    Channel(String),
    User(String),
    Email(String),
    WebLink,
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
    #[serde(default)]
    pub link: Option<bool>,
    #[serde(default)]
    pub expires_in_seconds: Option<i64>,
    #[serde(default)]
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
}
