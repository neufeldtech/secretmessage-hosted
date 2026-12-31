use secretmessage_core::validate_response_url;
use serde_json::{json, Value};
use worker::{Error, Fetch, Headers, Method, Request, RequestInit, Result};

const VIEWS_OPEN_URL: &str = "https://slack.com/api/views.open";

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
    let headers = Headers::new();
    headers.set("Content-Type", "application/json; charset=utf-8")?;
    headers.set("Authorization", &format!("Bearer {bot_token}"))?;

    let body = serde_json::to_string(&json!({
        "trigger_id": trigger_id,
        "view": view,
    }))
    .map_err(|_| Error::RustError("failed to serialize views.open payload".into()))?;

    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(Some(body.into()));

    let req = Request::new_with_init(VIEWS_OPEN_URL, &init)?;
    let mut resp = Fetch::Request(req).send().await?;
    let status = resp.status_code();
    let text = resp.text().await.unwrap_or_default();

    if !(200..300).contains(&status) {
        return Err(Error::RustError(format!(
            "Slack views.open returned HTTP {status}"
        )));
    }

    let parsed: Value = serde_json::from_str(&text)
        .map_err(|_| Error::RustError("Slack views.open returned invalid JSON".into()))?;
    if parsed.get("ok").and_then(Value::as_bool) != Some(true) {
        let slack_err = parsed
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("unknown_error");
        let details: String = parsed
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
        let msg = if details.is_empty() {
            format!("Slack views.open failed: {slack_err}")
        } else {
            format!("Slack views.open failed: {slack_err} ({details})")
        };
        return Err(Error::RustError(msg));
    }
    Ok(())
}
