use secretmessage_core::{
    build_bots_info_url, build_users_info_url, encode_form_pairs,
    parse_slack_user_is_workspace_admin, validate_response_url,
};
use serde_json::{json, Value};
use std::fmt;
use worker::{Error, Fetch, Headers, Method, Request, RequestInit, Result};

const VIEWS_OPEN_URL: &str = "https://slack.com/api/views.open";
const VIEWS_PUSH_URL: &str = "https://slack.com/api/views.push";
const VIEWS_UPDATE_URL: &str = "https://slack.com/api/views.update";
const VIEWS_PUBLISH_URL: &str = "https://slack.com/api/views.publish";
const CONVERSATIONS_OPEN_URL: &str = "https://slack.com/api/conversations.open";
const CHAT_POST_MESSAGE_URL: &str = "https://slack.com/api/chat.postMessage";
const AUTH_TEST_URL: &str = "https://slack.com/api/auth.test";
const OAUTH_V2_ACCESS_URL: &str = "https://slack.com/api/oauth.v2.access";
const TOOLING_TOKENS_ROTATE_URL: &str = "https://slack.com/api/tooling.tokens.rotate";
const APPS_MANIFEST_UPDATE_URL: &str = "https://slack.com/api/apps.manifest.update";
const USERS_LOOKUP_BY_EMAIL_URL: &str = "https://slack.com/api/users.lookupByEmail";
const GITHUB_LATEST_RELEASE_URL: &str =
    "https://api.github.com/repos/neufeldtech/secretmessage-hosted/releases/latest";

#[derive(Debug, Clone)]
pub struct SlackApiError {
    pub status: u16,
    pub code: String,
    pub needed_scope: Option<String>,
    pub detail: Option<String>,
    pub oauth_scopes: Option<String>,
}

struct SlackApiResponse {
    body: Value,
    oauth_scopes: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AuthTestResult {
    pub team_id: String,
    pub bot_id: Option<String>,
    pub oauth_scopes: Option<String>,
}

#[derive(Debug, Clone)]
pub struct BotInfoResult {
    pub app_id: Option<String>,
    pub icon_url: Option<String>,
}

#[derive(Debug, Clone)]
pub struct OAuthV2AccessResult {
    pub access_token: String,
    pub scope: String,
    pub team_id: String,
    pub app_id: String,
}

#[derive(Debug, Clone)]
pub struct RotatedConfigToken {
    pub access_token: String,
    pub refresh_token: String,
}

impl fmt::Display for SlackApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Slack API error (HTTP {}): {}", self.status, self.code)?;
        if let Some(ref scope) = self.needed_scope {
            write!(f, " [needed: {scope}]")?;
        }
        if let Some(ref detail) = self.detail {
            write!(f, " ({detail})")?;
        }
        Ok(())
    }
}

fn parse_slack_api_response(
    method_name: &str,
    status: u16,
    text: &str,
    oauth_scopes: Option<String>,
) -> std::result::Result<SlackApiResponse, SlackApiError> {
    if !(200..300).contains(&status) {
        return Err(SlackApiError {
            status,
            code: format!("http_{status}"),
            needed_scope: None,
            detail: Some(format!("{method_name} returned non-2xx status")),
            oauth_scopes,
        });
    }

    let parsed: Value = serde_json::from_str(text).map_err(|_| SlackApiError {
        status,
        code: "invalid_json".to_string(),
        needed_scope: None,
        detail: Some(format!("{method_name} returned invalid JSON")),
        oauth_scopes: oauth_scopes.clone(),
    })?;

    if parsed.get("ok").and_then(Value::as_bool) != Some(true) {
        let code = parsed
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("unknown_error")
            .to_string();
        let needed_scope = parsed
            .get("needed")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let meta_detail: String = parsed
            .get("response_metadata")
            .and_then(|m| m.get("messages"))
            .and_then(Value::as_array)
            .map(|msgs| {
                msgs.iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join("; ")
            })
            .unwrap_or_default();
        let detail_str: String = if !meta_detail.is_empty() {
            meta_detail.chars().take(300).collect()
        } else {
            parsed
                .get("errors")
                .and_then(Value::as_array)
                .map(|errs| {
                    errs.iter()
                        .filter_map(|e| {
                            let msg = e.get("message").and_then(Value::as_str)?;
                            match e.get("pointer").and_then(Value::as_str) {
                                Some(ptr) if !ptr.is_empty() => Some(format!("{ptr}: {msg}")),
                                _ => Some(msg.to_string()),
                            }
                        })
                        .collect::<Vec<_>>()
                        .join("; ")
                })
                .unwrap_or_default()
                .chars()
                .take(300)
                .collect()
        };
        let detail = if detail_str.is_empty() {
            None
        } else {
            Some(detail_str)
        };
        return Err(SlackApiError {
            status,
            code,
            needed_scope,
            detail,
            oauth_scopes,
        });
    }

    Ok(SlackApiResponse {
        body: parsed,
        oauth_scopes,
    })
}

async fn slack_api_post(
    method_name: &str,
    url: &str,
    bot_token: &str,
    payload: &Value,
) -> std::result::Result<SlackApiResponse, SlackApiError> {
    let headers = Headers::new();
    let _ = headers.set("Content-Type", "application/json; charset=utf-8");
    let _ = headers.set("Authorization", &format!("Bearer {bot_token}"));

    let body = serde_json::to_string(payload).map_err(|_| SlackApiError {
        status: 0,
        code: "serialize_failed".to_string(),
        needed_scope: None,
        detail: Some(format!("failed to serialize {method_name} payload")),
        oauth_scopes: None,
    })?;

    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(Some(body.into()));

    let req = Request::new_with_init(url, &init).map_err(|_| SlackApiError {
        status: 0,
        code: "request_build_failed".to_string(),
        needed_scope: None,
        detail: Some(format!("failed to construct {method_name} request")),
        oauth_scopes: None,
    })?;
    let mut resp = Fetch::Request(req)
        .send()
        .await
        .map_err(|_| SlackApiError {
            status: 0,
            code: "network_error".to_string(),
            needed_scope: None,
            detail: Some(format!("failed to send {method_name} request")),
            oauth_scopes: None,
        })?;
    let status = resp.status_code();
    let oauth_scopes = resp
        .headers()
        .get("x-oauth-scopes")
        .ok()
        .flatten()
        .filter(|s| !s.trim().is_empty());
    let text = resp.text().await.unwrap_or_default();
    parse_slack_api_response(method_name, status, &text, oauth_scopes)
}

async fn slack_api_form_post(
    method_name: &str,
    url: &str,
    params: &[(&str, &str)],
) -> std::result::Result<SlackApiResponse, SlackApiError> {
    let headers = Headers::new();
    let _ = headers.set("Content-Type", "application/x-www-form-urlencoded");

    let body = encode_form_pairs(params);

    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(Some(body.into()));

    let req = Request::new_with_init(url, &init).map_err(|_| SlackApiError {
        status: 0,
        code: "request_build_failed".to_string(),
        needed_scope: None,
        detail: Some(format!("failed to construct {method_name} request")),
        oauth_scopes: None,
    })?;
    let mut resp = Fetch::Request(req)
        .send()
        .await
        .map_err(|_| SlackApiError {
            status: 0,
            code: "network_error".to_string(),
            needed_scope: None,
            detail: Some(format!("failed to send {method_name} request")),
            oauth_scopes: None,
        })?;
    let status = resp.status_code();
    let oauth_scopes = resp
        .headers()
        .get("x-oauth-scopes")
        .ok()
        .flatten()
        .filter(|s| !s.trim().is_empty());
    let text = resp.text().await.unwrap_or_default();
    parse_slack_api_response(method_name, status, &text, oauth_scopes)
}

/// Posts a JSON message payload to a validated Slack `response_url`.
pub async fn post_response_url(response_url: &str, payload: &Value) -> Result<()> {
    validate_response_url(response_url)
        .map_err(|_| Error::RustError("invalid Slack response_url".into()))?;

    let headers = Headers::new();
    headers.set("Content-Type", "application/json; charset=utf-8")?;

    let body = serde_json::to_string(payload)
        .map_err(|_| Error::RustError("failed to serialize Slack payload".into()))?;

    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(Some(body.into()));

    let req = Request::new_with_init(response_url, &init)?;
    let mut resp = Fetch::Request(req).send().await?;
    let status = resp.status_code();
    let body_text = resp.text().await.unwrap_or_default();

    if !(200..300).contains(&status) {
        let snippet: String = body_text.trim().chars().take(200).collect();
        let msg = if snippet.is_empty() {
            format!("Slack response_url returned HTTP {status}")
        } else {
            format!("Slack response_url returned HTTP {status}: {snippet}")
        };
        return Err(Error::RustError(msg));
    }
    Ok(())
}

/// Opens a Block Kit modal via Slack's `views.open` API, returning any `x-oauth-scopes` header.
pub async fn open_modal(
    bot_token: &str,
    trigger_id: &str,
    view: &Value,
) -> std::result::Result<Option<String>, SlackApiError> {
    let payload = json!({
        "trigger_id": trigger_id,
        "view": view,
    });
    slack_api_post("views.open", VIEWS_OPEN_URL, bot_token, &payload)
        .await
        .map(|resp| resp.oauth_scopes)
}

/// Pushes a stacked Block Kit modal onto an existing modal via Slack's `views.push` API.
pub async fn push_modal(bot_token: &str, trigger_id: &str, view: &Value) -> Result<()> {
    let payload = json!({
        "trigger_id": trigger_id,
        "view": view,
    });
    slack_api_post("views.push", VIEWS_PUSH_URL, bot_token, &payload)
        .await
        .map(|_| ())
        .map_err(|err| Error::RustError(format!("Slack views.push failed: {err}")))
}

/// Updates an open Block Kit modal via Slack's `views.update` API.
pub async fn update_modal(
    bot_token: &str,
    view_id: &str,
    hash: Option<&str>,
    view: &Value,
) -> Result<()> {
    let mut payload = json!({
        "view_id": view_id,
        "view": view,
    });
    if let Some(h) = hash.filter(|s| !s.is_empty()) {
        payload["hash"] = Value::String(h.to_string());
    }
    slack_api_post("views.update", VIEWS_UPDATE_URL, bot_token, &payload)
        .await
        .map(|_| ())
        .map_err(|err| Error::RustError(format!("Slack views.update failed: {err}")))
}

/// Publishes a user's App Home tab view via Slack's `views.publish` API, returning any `x-oauth-scopes` header.
pub async fn publish_home_view(
    bot_token: &str,
    user_id: &str,
    view: &Value,
) -> std::result::Result<Option<String>, SlackApiError> {
    let payload = json!({
        "user_id": user_id,
        "view": view,
    });
    slack_api_post("views.publish", VIEWS_PUBLISH_URL, bot_token, &payload)
        .await
        .map(|resp| resp.oauth_scopes)
}

/// Checks the active bot token via `auth.test` and returns `team_id`, `bot_id`, and `x-oauth-scopes`.
pub async fn auth_test(bot_token: &str) -> std::result::Result<AuthTestResult, SlackApiError> {
    let resp = slack_api_post("auth.test", AUTH_TEST_URL, bot_token, &json!({})).await?;
    let team_id = resp
        .body
        .get("team_id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let bot_id = resp
        .body
        .get("bot_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    Ok(AuthTestResult {
        team_id,
        bot_id,
        oauth_scopes: resp.oauth_scopes,
    })
}

/// Fetches bot metadata (`app_id`, icon URL) via `bots.info` (requires `users:read`).
pub async fn get_bot_info(
    bot_token: &str,
    bot_id: &str,
) -> std::result::Result<BotInfoResult, SlackApiError> {
    let url = build_bots_info_url(bot_id);
    let headers = Headers::new();
    let _ = headers.set("Authorization", &format!("Bearer {bot_token}"));

    let mut init = RequestInit::new();
    init.with_method(Method::Get).with_headers(headers);

    let req = Request::new_with_init(&url, &init).map_err(|_| SlackApiError {
        status: 0,
        code: "request_build_failed".to_string(),
        needed_scope: None,
        detail: Some("failed to construct bots.info request".to_string()),
        oauth_scopes: None,
    })?;
    let mut resp = Fetch::Request(req)
        .send()
        .await
        .map_err(|_| SlackApiError {
            status: 0,
            code: "network_error".to_string(),
            needed_scope: None,
            detail: Some("failed to send bots.info request".to_string()),
            oauth_scopes: None,
        })?;
    let status = resp.status_code();
    let oauth_scopes = resp
        .headers()
        .get("x-oauth-scopes")
        .ok()
        .flatten()
        .filter(|s| !s.trim().is_empty());
    let text = resp.text().await.unwrap_or_default();
    let parsed = parse_slack_api_response("bots.info", status, &text, oauth_scopes)?;
    let bot = parsed.body.get("bot");
    let app_id = bot
        .and_then(|b| b.get("app_id"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let icons = bot.and_then(|b| b.get("icons"));
    let icon_url = ["image_72", "image_48", "image_36"].iter().find_map(|key| {
        icons
            .and_then(|i| i.get(*key))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
    });
    Ok(BotInfoResult { app_id, icon_url })
}

/// Checks whether `user_id` is an active, non-bot, non-guest Slack workspace admin/owner
/// via `users.info` (requires `users:read`).
pub async fn check_user_workspace_admin(
    bot_token: &str,
    user_id: &str,
) -> std::result::Result<bool, SlackApiError> {
    let url = build_users_info_url(user_id);
    let headers = Headers::new();
    let _ = headers.set("Authorization", &format!("Bearer {bot_token}"));

    let mut init = RequestInit::new();
    init.with_method(Method::Get).with_headers(headers);

    let req = Request::new_with_init(&url, &init).map_err(|_| SlackApiError {
        status: 0,
        code: "request_build_failed".to_string(),
        needed_scope: None,
        detail: Some("failed to construct users.info request".to_string()),
        oauth_scopes: None,
    })?;
    let mut resp = Fetch::Request(req)
        .send()
        .await
        .map_err(|_| SlackApiError {
            status: 0,
            code: "network_error".to_string(),
            needed_scope: None,
            detail: Some("failed to send users.info request".to_string()),
            oauth_scopes: None,
        })?;
    let status = resp.status_code();
    let text = resp.text().await.unwrap_or_default();
    let parsed = parse_slack_api_response("users.info", status, &text, None)?;
    Ok(parsed
        .body
        .get("user")
        .map(|u| parse_slack_user_is_workspace_admin(u, user_id))
        .unwrap_or(false))
}

/// Exchanges an OAuth v2 authorization code for a single-workspace bot token.
pub async fn exchange_oauth_v2_code(
    client_id: &str,
    client_secret: &str,
    code: &str,
    redirect_uri: &str,
) -> std::result::Result<OAuthV2AccessResult, SlackApiError> {
    let resp = slack_api_form_post(
        "oauth.v2.access",
        OAUTH_V2_ACCESS_URL,
        &[
            ("client_id", client_id),
            ("client_secret", client_secret),
            ("code", code),
            ("redirect_uri", redirect_uri),
        ],
    )
    .await?;

    let access_token = resp
        .body
        .get("access_token")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .ok_or_else(|| SlackApiError {
            status: 200,
            code: "missing_access_token".to_string(),
            needed_scope: None,
            detail: Some("oauth.v2.access response omitted access_token".to_string()),
            oauth_scopes: resp.oauth_scopes.clone(),
        })?;
    let team_id = resp
        .body
        .get("team")
        .and_then(|t| t.get("id"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .ok_or_else(|| SlackApiError {
            status: 200,
            code: "missing_team_id".to_string(),
            needed_scope: None,
            detail: Some("oauth.v2.access response omitted team.id".to_string()),
            oauth_scopes: resp.oauth_scopes.clone(),
        })?;
    let app_id = resp
        .body
        .get("app_id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let scope = resp
        .body
        .get("scope")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .or(resp.oauth_scopes)
        .unwrap_or_default();

    Ok(OAuthV2AccessResult {
        access_token,
        scope,
        team_id,
        app_id,
    })
}

/// Rotates a single-use Slack App Configuration refresh token (`xoxe-1-...`).
pub async fn rotate_config_token(
    refresh_token: &str,
) -> std::result::Result<RotatedConfigToken, SlackApiError> {
    let resp = slack_api_form_post(
        "tooling.tokens.rotate",
        TOOLING_TOKENS_ROTATE_URL,
        &[("refresh_token", refresh_token)],
    )
    .await?;

    let access_token = resp
        .body
        .get("token")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .ok_or_else(|| SlackApiError {
            status: 200,
            code: "missing_config_token".to_string(),
            needed_scope: None,
            detail: Some("tooling.tokens.rotate omitted token".to_string()),
            oauth_scopes: None,
        })?;
    let new_refresh = resp
        .body
        .get("refresh_token")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .ok_or_else(|| SlackApiError {
            status: 200,
            code: "missing_refresh_token".to_string(),
            needed_scope: None,
            detail: Some("tooling.tokens.rotate omitted refresh_token".to_string()),
            oauth_scopes: None,
        })?;

    Ok(RotatedConfigToken {
        access_token,
        refresh_token: new_refresh,
    })
}

/// Updates an existing Slack app's manifest via `apps.manifest.update`.
pub async fn update_app_manifest(
    config_access_token: &str,
    app_id: &str,
    manifest_json: &str,
) -> std::result::Result<(), SlackApiError> {
    let payload = json!({
        "app_id": app_id,
        "manifest": manifest_json,
    });
    slack_api_post(
        "apps.manifest.update",
        APPS_MANIFEST_UPDATE_URL,
        config_access_token,
        &payload,
    )
    .await
    .map(|_| ())
}

async fn slack_api_auth_form_post(
    method_name: &str,
    url: &str,
    bot_token: &str,
    params: &[(&str, &str)],
) -> std::result::Result<SlackApiResponse, SlackApiError> {
    let headers = Headers::new();
    let _ = headers.set("Content-Type", "application/x-www-form-urlencoded");
    let _ = headers.set("Authorization", &format!("Bearer {bot_token}"));

    let body = encode_form_pairs(params);

    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(Some(body.into()));

    let req = Request::new_with_init(url, &init).map_err(|_| SlackApiError {
        status: 0,
        code: "request_build_failed".to_string(),
        needed_scope: None,
        detail: Some(format!("failed to construct {method_name} request")),
        oauth_scopes: None,
    })?;
    let mut resp = Fetch::Request(req)
        .send()
        .await
        .map_err(|_| SlackApiError {
            status: 0,
            code: "network_error".to_string(),
            needed_scope: None,
            detail: Some(format!("failed to send {method_name} request")),
            oauth_scopes: None,
        })?;
    let status = resp.status_code();
    let oauth_scopes = resp
        .headers()
        .get("x-oauth-scopes")
        .ok()
        .flatten()
        .filter(|s| !s.trim().is_empty());
    let text = resp.text().await.unwrap_or_default();
    parse_slack_api_response(method_name, status, &text, oauth_scopes)
}

/// Resolves a Slack user ID from an email address via `users.lookupByEmail` using a POST form body
/// so email addresses are kept out of URL query strings.
pub async fn lookup_user_by_email(
    bot_token: &str,
    email: &str,
) -> std::result::Result<String, SlackApiError> {
    let parsed = slack_api_auth_form_post(
        "users.lookupByEmail",
        USERS_LOOKUP_BY_EMAIL_URL,
        bot_token,
        &[("email", email)],
    )
    .await?;

    let status = 200;
    parsed
        .body
        .get("user")
        .and_then(|u| u.get("id"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .ok_or_else(|| SlackApiError {
            status,
            code: "missing_user_id".to_string(),
            needed_scope: None,
            detail: Some("users.lookupByEmail response omitted user.id".to_string()),
            oauth_scopes: parsed.oauth_scopes,
        })
}

/// Opens or retrieves a direct-message channel for a Slack user via `conversations.open`.
pub async fn open_dm_channel(
    bot_token: &str,
    user_id: &str,
) -> std::result::Result<String, SlackApiError> {
    let parsed = slack_api_post(
        "conversations.open",
        CONVERSATIONS_OPEN_URL,
        bot_token,
        &json!({ "users": user_id }),
    )
    .await?;

    parsed
        .body
        .get("channel")
        .and_then(|c| c.get("id"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .ok_or_else(|| SlackApiError {
            status: 200,
            code: "missing_channel_id".to_string(),
            needed_scope: None,
            detail: Some("conversations.open response omitted channel.id".to_string()),
            oauth_scopes: parsed.oauth_scopes,
        })
}

/// Posts a message to a Slack channel or DM via `chat.postMessage`, returning `(channel, ts)`.
pub async fn post_chat_message(
    bot_token: &str,
    payload: &Value,
) -> std::result::Result<(String, String), SlackApiError> {
    let parsed = slack_api_post(
        "chat.postMessage",
        CHAT_POST_MESSAGE_URL,
        bot_token,
        payload,
    )
    .await?;
    let channel = parsed
        .body
        .get("channel")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let ts = parsed
        .body
        .get("ts")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    Ok((channel, ts))
}

/// Fetches the latest published GitHub Release tag (`vX.Y.Z`) on demand for Doctor checks.
pub async fn fetch_latest_github_release_tag(version: &str) -> Option<String> {
    let headers = Headers::new();
    let _ = headers.set("User-Agent", &format!("secretmessage-hosted/{version}"));
    let _ = headers.set("Accept", "application/vnd.github+json");

    let mut init = RequestInit::new();
    init.with_method(Method::Get).with_headers(headers);

    let req = Request::new_with_init(GITHUB_LATEST_RELEASE_URL, &init).ok()?;
    let mut resp = Fetch::Request(req).send().await.ok()?;
    let status = resp.status_code();
    if !(200..300).contains(&status) {
        return None;
    }
    let text = resp.text().await.ok()?;
    let parsed: Value = serde_json::from_str(&text).ok()?;
    parsed
        .get("tag_name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}
