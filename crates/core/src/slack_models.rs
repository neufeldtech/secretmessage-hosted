use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use thiserror::Error;
use url::Url;

pub const ACTION_READ_SECRET: &str = "read_secret";
pub const ACTION_DELETE_EPHEMERAL: &str = "delete_ephemeral";
pub const ACTION_REVOKE_SECRET: &str = "revoke_secret";
pub const ACTION_EXPIRY_PRESET_SELECT: &str = "expiry_preset_select";
pub const ACTION_EXPIRY_PRESET_4H: &str = "expiry_preset_4h";
pub const ACTION_EXPIRY_PRESET_1D: &str = "expiry_preset_1d";
pub const ACTION_EXPIRY_PRESET_7D: &str = "expiry_preset_7d";
pub const ACTION_OPEN_PREFERENCES: &str = "open_preferences_modal";
pub const ACTION_OPEN_UPGRADE_URL: &str = "open_upgrade_url";
pub const ACTION_OPEN_LOGO_DOWNLOAD: &str = "open_logo_download";
pub const ACTION_OPEN_APP_SETTINGS: &str = "open_app_settings";
pub const ACTION_OPEN_API_TOKENS_MODAL: &str = "open_api_tokens_modal";
pub const ACTION_OPEN_CREATE_API_TOKEN_MODAL: &str = "open_create_api_token_modal";
pub const ACTION_OPEN_API_DOCS_MODAL: &str = "open_api_docs_modal";
pub const ACTION_OPEN_UPGRADE_GUIDE_MODAL: &str = "open_upgrade_guide_modal";
pub const ACTION_HOME_REVOKE_API_TOKEN: &str = "home_revoke_api_token";
pub const ACTION_MODAL_REVOKE_API_TOKEN: &str = "modal_revoke_api_token";
pub const ACTION_HOME_PREF_INLINE_MODE: &str = "home_pref_inline_mode";
pub const ACTION_HOME_PREF_EXPIRY: &str = "home_pref_expiry";
pub const ACTION_HOME_PREF_DELIVERY: &str = "home_pref_delivery";
pub const ACTION_HOME_REVOKE_WEB_SECRET: &str = "home_revoke_web_secret";
pub const ACTION_HOME_RUN_DOCTOR: &str = "home_run_doctor";
pub const MODAL_CALLBACK_ID: &str = "create_secret_modal";
pub const PREFERENCES_MODAL_CALLBACK_ID: &str = "user_preferences_modal";
pub const API_TOKENS_MODAL_CALLBACK_ID: &str = "api_tokens_modal";
pub const CREATE_API_TOKEN_MODAL_CALLBACK_ID: &str = "create_api_token_modal";
pub const API_TOKEN_CREATED_MODAL_CALLBACK_ID: &str = "api_token_created_modal";
pub const API_DOCS_MODAL_CALLBACK_ID: &str = "api_docs_modal";
pub const UPGRADE_GUIDE_MODAL_CALLBACK_ID: &str = "upgrade_guide_modal";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SlackError {
    #[error("missing required field: {0}")]
    MissingField(&'static str),
    #[error("invalid interaction payload JSON")]
    InvalidPayloadJson,
    #[error("unsupported interaction type")]
    UnsupportedInteractionType,
    #[error("invalid response_url")]
    InvalidResponseUrl,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlashCommand {
    pub command: String,
    pub text: String,
    pub team_id: String,
    pub user_id: String,
    pub user_name: String,
    pub trigger_id: String,
    pub response_url: String,
    pub api_app_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct SlackTeam {
    pub id: String,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct SlackUser {
    pub id: String,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
}

impl SlackUser {
    pub fn display_name(&self) -> &str {
        self.name
            .as_deref()
            .filter(|s| !s.is_empty())
            .or_else(|| self.username.as_deref().filter(|s| !s.is_empty()))
            .unwrap_or(&self.id)
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct SelectedOption {
    pub value: String,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct BlockAction {
    pub action_id: String,
    #[serde(default)]
    pub value: Option<String>,
    #[serde(default)]
    pub selected_option: Option<SelectedOption>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct ViewPayload {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub hash: Option<String>,
    #[serde(default)]
    pub callback_id: String,
    #[serde(default)]
    pub private_metadata: String,
    #[serde(default)]
    pub state: Option<ViewState>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct ViewState {
    #[serde(default)]
    pub values: HashMap<String, HashMap<String, Value>>,
}

impl ViewPayload {
    pub fn get_text_value(&self, block_id: &str, action_id: &str) -> Option<String> {
        self.state
            .as_ref()?
            .values
            .get(block_id)?
            .get(action_id)?
            .get("value")?
            .as_str()
            .map(ToOwned::to_owned)
    }

    pub fn get_selected_date_time(&self, block_id: &str, action_id: &str) -> Option<i64> {
        let val = self
            .state
            .as_ref()?
            .values
            .get(block_id)?
            .get(action_id)?
            .get("selected_date_time")?;
        val.as_i64().or_else(|| val.as_f64().map(|f| f as i64))
    }

    pub fn get_selected_option_value(&self, block_id: &str, action_id: &str) -> Option<String> {
        self.state
            .as_ref()?
            .values
            .get(block_id)?
            .get(action_id)?
            .get("selected_option")?
            .get("value")?
            .as_str()
            .map(ToOwned::to_owned)
    }

    /// Finds a `datetimepicker` value inside a dynamically suffixed block ID (e.g. `expiry_datetime_block_2`).
    pub fn find_selected_date_time_by_prefix(
        &self,
        block_prefix: &str,
        action_id: &str,
    ) -> Option<(String, i64)> {
        let values = &self.state.as_ref()?.values;
        for (block_id, actions) in values {
            if !block_id.starts_with(block_prefix) {
                continue;
            }
            if let Some(val) = actions
                .get(action_id)
                .and_then(|a| a.get("selected_date_time"))
            {
                if let Some(ts) = val.as_i64().or_else(|| val.as_f64().map(|f| f as i64)) {
                    return Some((block_id.clone(), ts));
                }
            }
        }
        None
    }
    /// Finds a `static_select` value inside a dynamically suffixed block ID (e.g. `delivery_mode_block_2`).
    pub fn find_selected_option_by_prefix(
        &self,
        block_prefix: &str,
        action_id: &str,
    ) -> Option<String> {
        let values = &self.state.as_ref()?.values;
        for (block_id, actions) in values {
            if !block_id.starts_with(block_prefix) {
                continue;
            }
            if let Some(opt) = actions
                .get(action_id)
                .and_then(|a| a.get("selected_option"))
                .and_then(|o| o.get("value"))
                .and_then(Value::as_str)
            {
                return Some(opt.to_string());
            }
        }
        None
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModalMetadata {
    pub response_url: String,
    #[serde(default)]
    pub expiry_rev: u32,
    #[serde(default)]
    pub delivery_rev: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PreferencesModalMetadata {
    pub parent_view_id: String,
    pub parent_response_url: String,
    #[serde(default)]
    pub parent_expiry_rev: u32,
    #[serde(default)]
    pub parent_delivery_rev: u32,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(tag = "type")]
pub enum InteractionPayload {
    #[serde(rename = "block_actions")]
    BlockActions {
        team: SlackTeam,
        user: SlackUser,
        #[serde(default)]
        api_app_id: Option<String>,
        #[serde(default)]
        trigger_id: Option<String>,
        #[serde(default)]
        response_url: Option<String>,
        #[serde(default)]
        view: Option<ViewPayload>,
        #[serde(default)]
        actions: Vec<BlockAction>,
    },
    #[serde(rename = "view_submission")]
    ViewSubmission {
        team: SlackTeam,
        user: SlackUser,
        #[serde(default)]
        api_app_id: Option<String>,
        view: ViewPayload,
    },
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct SlackEvent {
    #[serde(rename = "type")]
    pub event_type: String,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub tab: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlackEventEnvelope {
    UrlVerification {
        challenge: String,
    },
    EventCallback {
        team_id: String,
        api_app_id: Option<String>,
        event: SlackEvent,
    },
    Ignored,
}

/// Parses a Slack Events API JSON envelope (`url_verification` or `event_callback`).
pub fn parse_slack_event(raw_json: &str) -> Result<SlackEventEnvelope, SlackError> {
    let raw: Value = serde_json::from_str(raw_json).map_err(|_| SlackError::InvalidPayloadJson)?;
    match raw.get("type").and_then(Value::as_str) {
        Some("url_verification") => {
            let challenge = raw
                .get("challenge")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or(SlackError::MissingField("challenge"))?
                .to_string();
            Ok(SlackEventEnvelope::UrlVerification { challenge })
        }
        Some("event_callback") => {
            let team_id = raw
                .get("team_id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let api_app_id = raw
                .get("api_app_id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned);
            let event_val = raw
                .get("event")
                .cloned()
                .ok_or(SlackError::MissingField("event"))?;
            let event: SlackEvent =
                serde_json::from_value(event_val).map_err(|_| SlackError::InvalidPayloadJson)?;
            Ok(SlackEventEnvelope::EventCallback {
                team_id,
                api_app_id,
                event,
            })
        }
        Some(_) => Ok(SlackEventEnvelope::Ignored),
        None => Err(SlackError::InvalidPayloadJson),
    }
}

/// Parses a Slack slash command `application/x-www-form-urlencoded` body.
pub fn parse_slash_command(form_body: &str) -> Result<SlashCommand, SlackError> {
    let mut map: HashMap<String, String> = HashMap::new();
    for (k, v) in url::form_urlencoded::parse(form_body.as_bytes()) {
        map.insert(k.into_owned(), v.into_owned());
    }

    let command = map
        .remove("command")
        .filter(|s| !s.is_empty())
        .ok_or(SlackError::MissingField("command"))?;
    let team_id = map
        .remove("team_id")
        .filter(|s| !s.is_empty())
        .ok_or(SlackError::MissingField("team_id"))?;
    let response_url = map
        .remove("response_url")
        .filter(|s| !s.is_empty())
        .ok_or(SlackError::MissingField("response_url"))?;

    Ok(SlashCommand {
        command,
        text: map.remove("text").unwrap_or_default(),
        team_id,
        user_id: map.remove("user_id").unwrap_or_default(),
        user_name: map.remove("user_name").unwrap_or_default(),
        trigger_id: map.remove("trigger_id").unwrap_or_default(),
        response_url,
        api_app_id: map.remove("api_app_id").filter(|s| !s.is_empty()),
    })
}

/// Extracts and parses the JSON `payload` field from a Slack interactive webhook form body.
pub fn extract_interaction_payload(form_body: &str) -> Result<InteractionPayload, SlackError> {
    let payload_json = url::form_urlencoded::parse(form_body.as_bytes())
        .find(|(k, _)| k == "payload")
        .map(|(_, v)| v.into_owned())
        .ok_or(SlackError::MissingField("payload"))?;

    let raw: Value =
        serde_json::from_str(&payload_json).map_err(|_| SlackError::InvalidPayloadJson)?;

    match raw.get("type").and_then(Value::as_str) {
        Some("block_actions") | Some("view_submission") => {
            serde_json::from_value(raw).map_err(|_| SlackError::InvalidPayloadJson)
        }
        Some(_) => Err(SlackError::UnsupportedInteractionType),
        None => Err(SlackError::InvalidPayloadJson),
    }
}

/// Validates that a Slack `response_url` strictly uses `https://hooks.slack.com/` on the default
/// port with a `/commands/` or `/actions/` path prefix.
pub fn validate_response_url(raw_url: &str) -> Result<(), SlackError> {
    let parsed = Url::parse(raw_url).map_err(|_| SlackError::InvalidResponseUrl)?;
    if parsed.scheme() != "https" {
        return Err(SlackError::InvalidResponseUrl);
    }
    if parsed.host_str() != Some("hooks.slack.com") {
        return Err(SlackError::InvalidResponseUrl);
    }
    if parsed.port().is_some() {
        return Err(SlackError::InvalidResponseUrl);
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(SlackError::InvalidResponseUrl);
    }
    let path = parsed.path();
    if !path.starts_with("/commands/") && !path.starts_with("/actions/") {
        return Err(SlackError::InvalidResponseUrl);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_slash_command_form_body() {
        let body = "command=%2Fsecret&text=hello+world+%F0%9F%94%90&team_id=T123&user_id=U456&user_name=alice&trigger_id=trig1&api_app_id=A0123ABCD&response_url=https%3A%2F%2Fhooks.slack.com%2Fcommands%2FT123%2F1%2Fabc";
        let cmd = parse_slash_command(body).unwrap();
        assert_eq!(cmd.command, "/secret");
        assert_eq!(cmd.text, "hello world 🔐");
        assert_eq!(cmd.team_id, "T123");
        assert_eq!(cmd.user_id, "U456");
        assert_eq!(cmd.user_name, "alice");
        assert_eq!(cmd.trigger_id, "trig1");
        assert_eq!(cmd.api_app_id.as_deref(), Some("A0123ABCD"));
        assert!(validate_response_url(&cmd.response_url).is_ok());
    }

    #[test]
    fn parses_block_actions_payload() {
        let payload = serde_json::json!({
            "type": "block_actions",
            "team": { "id": "T123" },
            "user": { "id": "U456", "username": "alice" },
            "response_url": "https://hooks.slack.com/actions/T123/1/xyz",
            "actions": [{
                "action_id": ACTION_READ_SECRET,
                "value": "secret-token-value"
            }]
        });
        let form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("payload", &payload.to_string())
            .finish();
        match extract_interaction_payload(&form).unwrap() {
            InteractionPayload::BlockActions {
                team,
                user,
                response_url,
                actions,
                ..
            } => {
                assert_eq!(team.id, "T123");
                assert_eq!(user.display_name(), "alice");
                assert!(response_url
                    .unwrap()
                    .starts_with("https://hooks.slack.com/"));
                assert_eq!(actions[0].action_id, ACTION_READ_SECRET);
                assert_eq!(actions[0].value.as_deref(), Some("secret-token-value"));
            }
            _ => panic!("expected BlockActions"),
        }
    }

    #[test]
    fn parses_view_submission_payload_and_datetime() {
        let payload = serde_json::json!({
            "type": "view_submission",
            "team": { "id": "T123" },
            "user": { "id": "U456", "name": "Alice" },
            "view": {
                "callback_id": MODAL_CALLBACK_ID,
                "private_metadata": "{\"response_url\":\"https://hooks.slack.com/commands/T123/1/a\"}",
                "state": {
                    "values": {
                        "secret_text_block": {
                            "secret_text_input": { "type": "plain_text_input", "value": "my secret" }
                        },
                        "expiry_datetime_block": {
                            "expiry_datetime_input": { "type": "datetimepicker", "selected_date_time": 1_799_282_640 }
                        },
                        "delivery_mode_block": {
                            "delivery_mode_input": {
                                "type": "static_select",
                                "selected_option": { "value": "web_notify" }
                            }
                        }
                    }
                }
            }
        });
        let form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("payload", &payload.to_string())
            .finish();
        match extract_interaction_payload(&form).unwrap() {
            InteractionPayload::ViewSubmission {
                team, user, view, ..
            } => {
                assert_eq!(team.id, "T123");
                assert_eq!(user.display_name(), "Alice");
                assert_eq!(
                    view.get_text_value("secret_text_block", "secret_text_input")
                        .as_deref(),
                    Some("my secret")
                );
                assert_eq!(
                    view.get_selected_date_time("expiry_datetime_block", "expiry_datetime_input"),
                    Some(1_799_282_640)
                );
                assert_eq!(
                    view.get_selected_option_value("delivery_mode_block", "delivery_mode_input")
                        .as_deref(),
                    Some("web_notify")
                );
            }
            _ => panic!("expected ViewSubmission"),
        }

        let null_payload = serde_json::json!({
            "type": "view_submission",
            "team": { "id": "T123" },
            "user": { "id": "U456", "name": "Alice" },
            "view": {
                "callback_id": MODAL_CALLBACK_ID,
                "private_metadata": "{\"response_url\":\"https://hooks.slack.com/commands/T123/1/a\"}",
                "state": {
                    "values": {
                        "secret_text_block": {
                            "secret_text_input": { "type": "plain_text_input", "value": "my secret" }
                        },
                        "expiry_datetime_block": {
                            "expiry_datetime_input": { "type": "datetimepicker", "selected_date_time": null }
                        }
                    }
                }
            }
        });
        let null_form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("payload", &null_payload.to_string())
            .finish();
        match extract_interaction_payload(&null_form).unwrap() {
            InteractionPayload::ViewSubmission { view, .. } => {
                assert_eq!(
                    view.get_selected_date_time("expiry_datetime_block", "expiry_datetime_input"),
                    None
                );
            }
            _ => panic!("expected ViewSubmission"),
        }
    }

    #[test]
    fn validates_response_url_against_ssrf() {
        assert!(validate_response_url("https://hooks.slack.com/commands/T1/2/3").is_ok());
        assert!(validate_response_url("https://hooks.slack.com/actions/T1/2/3").is_ok());
        assert!(validate_response_url("http://hooks.slack.com/commands/T1/2/3").is_err());
        assert!(validate_response_url("https://evil.example.com/commands").is_err());
        assert!(validate_response_url("https://hooks.slack.com.evil.com/commands").is_err());
        assert!(validate_response_url("https://user:pass@hooks.slack.com/commands").is_err());
        assert!(validate_response_url("https://hooks.slack.com:8443/commands/T1/2/3").is_err());
        assert!(validate_response_url("https://hooks.slack.com/services/T1/2/3").is_err());
        assert!(validate_response_url("https://hooks.slack.com/").is_err());
    }

    #[test]
    fn parses_modal_block_actions_metadata_and_prefixed_datetime() {
        let legacy: ModalMetadata =
            serde_json::from_str("{\"response_url\":\"https://hooks.slack.com/commands/1\"}")
                .unwrap();
        assert_eq!(legacy.expiry_rev, 0);
        assert_eq!(legacy.delivery_rev, 0);

        let rev: ModalMetadata = serde_json::from_str(
            "{\"response_url\":\"https://hooks.slack.com/commands/1\",\"expiry_rev\":3,\"delivery_rev\":2}",
        )
        .unwrap();
        assert_eq!(rev.expiry_rev, 3);
        assert_eq!(rev.delivery_rev, 2);

        let payload = serde_json::json!({
            "type": "block_actions",
            "team": { "id": "T123" },
            "user": { "id": "U456", "username": "alice" },
            "trigger_id": "trig_999",
            "view": {
                "id": "V123",
                "hash": "hash_abc",
                "callback_id": MODAL_CALLBACK_ID,
                "private_metadata": "{\"response_url\":\"https://hooks.slack.com/commands/1\",\"expiry_rev\":2}",
                "state": {
                    "values": {
                        "expiry_datetime_block_2": {
                            "expiry_datetime_input": { "type": "datetimepicker", "selected_date_time": 1_800_000_000 }
                        },
                        "delivery_mode_block_1": {
                            "delivery_mode_input": {
                                "type": "static_select",
                                "selected_option": { "value": "web_silent" }
                            }
                        }
                    }
                }
            },
            "actions": [{
                "action_id": ACTION_EXPIRY_PRESET_4H,
                "value": "4h"
            }]
        });
        let form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("payload", &payload.to_string())
            .finish();
        match extract_interaction_payload(&form).unwrap() {
            InteractionPayload::BlockActions {
                trigger_id,
                response_url,
                view,
                actions,
                ..
            } => {
                assert_eq!(trigger_id.as_deref(), Some("trig_999"));
                assert!(response_url.is_none());
                let v = view.unwrap();
                assert_eq!(v.id.as_deref(), Some("V123"));
                assert_eq!(v.hash.as_deref(), Some("hash_abc"));
                assert_eq!(
                    v.find_selected_date_time_by_prefix(
                        "expiry_datetime_block",
                        "expiry_datetime_input"
                    ),
                    Some(("expiry_datetime_block_2".to_string(), 1_800_000_000))
                );
                assert_eq!(
                    v.find_selected_option_by_prefix("delivery_mode_block", "delivery_mode_input")
                        .as_deref(),
                    Some("web_silent")
                );
                assert_eq!(actions[0].action_id, ACTION_EXPIRY_PRESET_4H);
            }
            _ => panic!("expected BlockActions"),
        }
    }

    #[test]
    fn parses_home_static_select_action_and_events_api() {
        let payload = serde_json::json!({
            "type": "block_actions",
            "team": { "id": "T123" },
            "user": { "id": "U456", "username": "alice" },
            "actions": [{
                "action_id": ACTION_HOME_PREF_EXPIRY,
                "selected_option": { "value": "14d" }
            }]
        });
        let form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("payload", &payload.to_string())
            .finish();
        match extract_interaction_payload(&form).unwrap() {
            InteractionPayload::BlockActions { actions, .. } => {
                assert_eq!(actions[0].action_id, ACTION_HOME_PREF_EXPIRY);
                assert_eq!(
                    actions[0]
                        .selected_option
                        .as_ref()
                        .map(|o| o.value.as_str()),
                    Some("14d")
                );
            }
            _ => panic!("expected BlockActions"),
        }

        let challenge =
            parse_slack_event(r#"{"type":"url_verification","challenge":"abc123"}"#).unwrap();
        assert_eq!(
            challenge,
            SlackEventEnvelope::UrlVerification {
                challenge: "abc123".to_string()
            }
        );

        let opened = parse_slack_event(
            r#"{"type":"event_callback","team_id":"T999","api_app_id":"A0123ABCD","event":{"type":"app_home_opened","user":"U111","tab":"home"}}"#,
        )
        .unwrap();
        assert_eq!(
            opened,
            SlackEventEnvelope::EventCallback {
                team_id: "T999".to_string(),
                api_app_id: Some("A0123ABCD".to_string()),
                event: SlackEvent {
                    event_type: "app_home_opened".to_string(),
                    user: Some("U111".to_string()),
                    tab: Some("home".to_string()),
                },
            }
        );

        assert_eq!(
            parse_slack_event(r#"{"type":"app_rate_limited"}"#).unwrap(),
            SlackEventEnvelope::Ignored
        );
    }
}
