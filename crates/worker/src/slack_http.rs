use secretmessage_core::{build_lookup_by_email_url, validate_response_url};
use serde_json::{json, Value};
use std::fmt;
use worker::{Error, Fetch, Headers, Method, Request, RequestInit, Result};

const VIEWS_OPEN_URL: &str = "https://slack.com/api/views.open";
const VIEWS_PUSH_URL: &str = "https://slack.com/api/views.push";
const VIEWS_UPDATE_URL: &str = "https://slack.com/api/views.update";
const VIEWS_PUBLISH_URL: &str = "https://slack.com/api/views.publish";
const CONVERSATIONS_OPEN_URL: &str = "https://slack.com/api/conversations.open";
const CHAT_POST_MESSAGE_URL: &str = "https://slack.com/api/chat.postMessage";

#[derive(Debug, Clone)]
pub struct SlackApiError {
    pub status: u16,
    pub code: String,
    pub needed_scope: Option<String>,
    pub detail: Option<String>,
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
) -> std::result::Result<Value, SlackApiError> {
    if !(200..300).contains(&status) {
        return Err(SlackApiError {
            status,
            code: format!("http_{status}"),
            needed_scope: None,
            detail: Some(format!("{method_name} returned non-2xx status")),
        });
    }

    let parsed: Value = serde_json::from_str(text).map_err(|_| SlackApiError {
        status,
        code: "invalid_json".to_string(),
        needed_scope: None,
        detail: Some(format!("{method_name} returned invalid JSON")),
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
        let detail_str: String = parsed
            .get("response_metadata")
            .and_then(|m| m.get("messages"))
            .and_then(Value::as_array)
            .map(|msgs| {
                msgs.iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join("; ")
            })
            .unwrap_or_default()
            .chars()
            .take(300)
            .collect();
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
        });
    }

    Ok(parsed)
}

async fn slack_api_post(
    method_name: &str,
    url: &str,
    bot_token: &str,
    payload: &Value,
) -> std::result::Result<Value, SlackApiError> {
    let headers = Headers::new();
    let _ = headers.set("Content-Type", "application/json; charset=utf-8");
    let _ = headers.set("Authorization", &format!("Bearer {bot_token}"));

    let body = serde_json::to_string(payload).map_err(|_| SlackApiError {
        status: 0,
        code: "serialize_failed".to_string(),
        needed_scope: None,
        detail: Some(format!("failed to serialize {method_name} payload")),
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
    })?;
    let mut resp = Fetch::Request(req)
        .send()
        .await
        .map_err(|_| SlackApiError {
            status: 0,
            code: "network_error".to_string(),
            needed_scope: None,
            detail: Some(format!("failed to send {method_name} request")),
        })?;
    let status = resp.status_code();
    let text = resp.text().await.unwrap_or_default();
    parse_slack_api_response(method_name, status, &text)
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

/// Opens a Block Kit modal via Slack's `views.open` API.
pub async fn open_modal(bot_token: &str, trigger_id: &str, view: &Value) -> Result<()> {
    let payload = json!({
        "trigger_id": trigger_id,
        "view": view,
    });
    slack_api_post("views.open", VIEWS_OPEN_URL, bot_token, &payload)
        .await
        .map(|_| ())
        .map_err(|err| Error::RustError(format!("Slack views.open failed: {err}")))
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

/// Publishes a user's App Home tab view via Slack's `views.publish` API.
pub async fn publish_home_view(bot_token: &str, user_id: &str, view: &Value) -> Result<()> {
    let payload = json!({
        "user_id": user_id,
        "view": view,
    });
    slack_api_post("views.publish", VIEWS_PUBLISH_URL, bot_token, &payload)
        .await
        .map(|_| ())
        .map_err(|err| Error::RustError(format!("Slack views.publish failed: {err}")))
}

/// Resolves a Slack user ID from an email address via `users.lookupByEmail`.
pub async fn lookup_user_by_email(
    bot_token: &str,
    email: &str,
) -> std::result::Result<String, SlackApiError> {
    let url = build_lookup_by_email_url(email);
    let headers = Headers::new();
    let _ = headers.set("Authorization", &format!("Bearer {bot_token}"));

    let mut init = RequestInit::new();
    init.with_method(Method::Get).with_headers(headers);

    let req = Request::new_with_init(&url, &init).map_err(|_| SlackApiError {
        status: 0,
        code: "request_build_failed".to_string(),
        needed_scope: None,
        detail: Some("failed to construct users.lookupByEmail request".to_string()),
    })?;
    let mut resp = Fetch::Request(req)
        .send()
        .await
        .map_err(|_| SlackApiError {
            status: 0,
            code: "network_error".to_string(),
            needed_scope: None,
            detail: Some("failed to send users.lookupByEmail request".to_string()),
        })?;
    let status = resp.status_code();
    let text = resp.text().await.unwrap_or_default();
    let parsed = parse_slack_api_response("users.lookupByEmail", status, &text)?;

    parsed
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
        .get("channel")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let ts = parsed
        .get("ts")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    Ok((channel, ts))
}
