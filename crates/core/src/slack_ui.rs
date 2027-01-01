use crate::api::{MAX_API_LABEL_CHARS, MAX_API_TOKEN_NAME_CHARS};
use crate::preferences::{
    normalize_delivery, normalize_expiry_preset, UserPreferences, EXPIRY_PRESET_14D,
    EXPIRY_PRESET_1D, EXPIRY_PRESET_30D, EXPIRY_PRESET_4H, EXPIRY_PRESET_7D,
};
pub use crate::preferences::{DELIVERY_SLACK, DELIVERY_WEB_NOTIFY, DELIVERY_WEB_SILENT};
use crate::slack_models::{
    ModalMetadata, PreferencesModalMetadata, ACTION_DELETE_EPHEMERAL, ACTION_EXPIRY_PRESET_SELECT,
    ACTION_HOME_PREF_DELIVERY, ACTION_HOME_PREF_EXPIRY, ACTION_HOME_PREF_INLINE_MODE,
    ACTION_HOME_REVOKE_API_TOKEN, ACTION_HOME_REVOKE_WEB_SECRET, ACTION_HOME_RUN_DOCTOR,
    ACTION_MODAL_REVOKE_API_TOKEN, ACTION_OPEN_API_DOCS_MODAL, ACTION_OPEN_API_TOKENS_MODAL,
    ACTION_OPEN_APP_SETTINGS, ACTION_OPEN_CREATE_API_TOKEN_MODAL, ACTION_OPEN_LOGO_DOWNLOAD,
    ACTION_OPEN_PREFERENCES, ACTION_OPEN_UPGRADE_GUIDE_MODAL, ACTION_OPEN_UPGRADE_URL,
    ACTION_READ_SECRET, ACTION_REVOKE_SECRET, API_DOCS_MODAL_CALLBACK_ID,
    API_TOKENS_MODAL_CALLBACK_ID, API_TOKEN_CREATED_MODAL_CALLBACK_ID,
    CREATE_API_TOKEN_MODAL_CALLBACK_ID, MODAL_CALLBACK_ID, PREFERENCES_MODAL_CALLBACK_ID,
    UPGRADE_GUIDE_MODAL_CALLBACK_ID,
};
use crate::upgrade::parse_semver;
use crate::{PROJECT_REPO_URL, PROJECT_SITE_URL};
use serde_json::{json, Map, Value};

pub const SECRET_TEXT_BLOCK_ID: &str = "secret_text_block";
pub const SECRET_TEXT_ACTION_ID: &str = "secret_text_input";
pub const SECRET_LABEL_BLOCK_ID: &str = "secret_label_block";
pub const SECRET_LABEL_ACTION_ID: &str = "secret_label_input";
pub const DELIVERY_MODE_BLOCK_ID: &str = "delivery_mode_block";
pub const DELIVERY_MODE_ACTION_ID: &str = "delivery_mode_input";
pub const EXPIRY_DATETIME_BLOCK_ID: &str = "expiry_datetime_block";
pub const EXPIRY_DATETIME_ACTION_ID: &str = "expiry_datetime_input";
pub const EXPIRY_PRESETS_BLOCK_ID: &str = "expiry_presets_block";
pub const PERSONAL_SETTINGS_BLOCK_ID: &str = "personal_settings_block";
pub const UPGRADE_NOTICE_BLOCK_ID: &str = "upgrade_notice_block";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeNotice {
    pub summary: String,
    pub upgrade_url: String,
}

fn upgrade_notice_block(notice: &UpgradeNotice) -> Value {
    json!({
        "type": "section",
        "block_id": UPGRADE_NOTICE_BLOCK_ID,
        "text": {
            "type": "mrkdwn",
            "text": format!(":warning: *App update needed*\n{}", notice.summary)
        },
        "accessory": {
            "type": "button",
            "style": "primary",
            "action_id": ACTION_OPEN_UPGRADE_URL,
            "text": {
                "type": "plain_text",
                "text": "Update App",
                "emoji": true
            },
            "url": notice.upgrade_url
        }
    })
}

pub const PREF_INLINE_MODE_BLOCK_ID: &str = "pref_inline_mode_block";
pub const PREF_INLINE_MODE_ACTION_ID: &str = "pref_inline_mode_input";
pub const PREF_EXPIRY_BLOCK_ID: &str = "pref_expiry_block";
pub const PREF_EXPIRY_ACTION_ID: &str = "pref_expiry_input";
pub const PREF_DELIVERY_BLOCK_ID: &str = "pref_delivery_block";
pub const PREF_DELIVERY_ACTION_ID: &str = "pref_delivery_input";
pub const API_TOKEN_NAME_BLOCK_ID: &str = "api_token_name_block";
pub const API_TOKEN_NAME_ACTION_ID: &str = "api_token_name_input";
pub const API_TOKEN_EXPIRY_BLOCK_ID: &str = "api_token_expiry_block";
pub const API_TOKEN_EXPIRY_ACTION_ID: &str = "api_token_expiry_input";
pub const API_TOKEN_MODES_BLOCK_ID: &str = "api_token_modes_block";
pub const API_TOKEN_MODES_ACTION_ID: &str = "api_token_modes_input";
pub const API_TOKEN_TARGETS_BLOCK_ID: &str = "api_token_targets_block";
pub const API_TOKEN_TARGETS_ACTION_ID: &str = "api_token_targets_input";
pub const API_TOKEN_VALUE_BLOCK_ID: &str = "api_token_value_block";
pub const API_TOKEN_VALUE_ACTION_ID: &str = "api_token_value_input";
pub const API_TOKEN_EXPIRY_NEVER: &str = "never";
pub const API_TOKEN_EXPIRY_30D: &str = "30d";
pub const API_TOKEN_EXPIRY_90D: &str = "90d";
pub const API_TOKEN_EXPIRY_365D: &str = "365d";
pub const API_TOKEN_MODES_ALL: &str = "all";
pub const MAX_UI_API_TOKENS: usize = 20;

pub const INLINE_MODE_MODAL: &str = "modal";
pub const INLINE_MODE_INSTANT: &str = "instant";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveWebSecretSummary {
    pub id_hash: String,
    pub label: Option<String>,
    pub expires_at: i64,
    pub notify_on_open: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveApiTokenSummary {
    pub token_id: String,
    pub name: String,
    pub token_prefix: String,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
    pub expires_at: Option<i64>,
    pub scope_summary: Option<String>,
}

#[derive(Debug, Clone, Copy)]
pub struct AppHomeApiTokens<'a> {
    pub tokens: &'a [ActiveApiTokenSummary],
    pub api_endpoint: &'a str,
    pub admin_restricted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppHomeDoctorSummary {
    pub scopes_granted: usize,
    pub scopes_required: usize,
    pub missing_scopes: Vec<&'static str>,
    pub events_verified: bool,
    pub home_tab_enabled: Option<bool>,
    pub token_source: Option<&'static str>,
    pub team_pinned: bool,
    pub admin_restricted: bool,
    pub oauth_configured: bool,
    pub manifest_sync_configured: bool,
    pub live_auth_ok: Option<bool>,
    pub latest_release: Option<String>,
    pub update_available: bool,
    pub custom_icon_set: Option<bool>,
    pub logo_download_url: String,
    pub display_settings_url: String,
    pub weak_encryption_key: bool,
}

/// Safe per-section limit beneath Slack's 3,000-character Block Kit `section.text` ceiling.
pub const MAX_BLOCK_TEXT_CHARS: usize = 2_900;

/// Slack's hard maximum character length for modal `plain_text_input` elements.
pub const MAX_MODAL_INPUT_CHARS: usize = 3_000;

const ACCENT_COLOR: &str = "#F38020";
const ERROR_COLOR: &str = "#E01E5A";

/// Returns a revisioned `block_id` for the modal `datetimepicker` so `views.update`
/// refreshes `initial_date_time` instead of reusing Slack's cached client value.
pub fn expiry_datetime_block_id(expiry_rev: u32) -> String {
    format!("{EXPIRY_DATETIME_BLOCK_ID}_{expiry_rev}")
}

/// Returns a revisioned `block_id` for the modal `delivery_mode` selector so `views.update`
/// refreshes `initial_option` when preferences change.
pub fn delivery_mode_block_id(delivery_rev: u32) -> String {
    format!("{DELIVERY_MODE_BLOCK_ID}_{delivery_rev}")
}

/// Returns a revisioned `block_id` for the modal `Quick expiry` selector so `views.update`
/// refreshes `initial_option` when the user picks a preset or updates defaults.
pub fn expiry_presets_block_id(expiry_rev: u32) -> String {
    format!("{EXPIRY_PRESETS_BLOCK_ID}_{expiry_rev}")
}

fn select_option(label: &str, value: &str) -> Value {
    json!({
        "text": {
            "type": "plain_text",
            "text": label
        },
        "value": value
    })
}

fn inline_mode_option(always_open_modal: bool) -> Value {
    if always_open_modal {
        select_option("Open composer pre-filled", INLINE_MODE_MODAL)
    } else {
        select_option("Send immediately (skip modal)", INLINE_MODE_INSTANT)
    }
}

fn inline_mode_options() -> Vec<Value> {
    vec![inline_mode_option(true), inline_mode_option(false)]
}

fn expiry_preset_option(preset: &str) -> Value {
    match normalize_expiry_preset(preset) {
        EXPIRY_PRESET_4H => select_option("4 hours", EXPIRY_PRESET_4H),
        EXPIRY_PRESET_1D => select_option("1 day", EXPIRY_PRESET_1D),
        EXPIRY_PRESET_14D => select_option("14 days", EXPIRY_PRESET_14D),
        EXPIRY_PRESET_30D => select_option("30 days", EXPIRY_PRESET_30D),
        _ => select_option("7 days", EXPIRY_PRESET_7D),
    }
}

fn expiry_preset_options() -> Vec<Value> {
    vec![
        expiry_preset_option(EXPIRY_PRESET_4H),
        expiry_preset_option(EXPIRY_PRESET_1D),
        expiry_preset_option(EXPIRY_PRESET_7D),
        expiry_preset_option(EXPIRY_PRESET_14D),
        expiry_preset_option(EXPIRY_PRESET_30D),
    ]
}

fn delivery_mode_option(delivery: &str) -> Value {
    match normalize_delivery(delivery) {
        DELIVERY_WEB_NOTIFY => select_option(
            "External one-time link (DM me when opened)",
            DELIVERY_WEB_NOTIFY,
        ),
        DELIVERY_WEB_SILENT => select_option(
            "External one-time link (no notification)",
            DELIVERY_WEB_SILENT,
        ),
        _ => select_option("Post in this Slack channel", DELIVERY_SLACK),
    }
}

fn delivery_mode_options() -> Vec<Value> {
    vec![
        delivery_mode_option(DELIVERY_SLACK),
        delivery_mode_option(DELIVERY_WEB_NOTIFY),
        delivery_mode_option(DELIVERY_WEB_SILENT),
    ]
}

/// Builds the Block Kit modal opened by `/secret` (pre-filling any trailing command text).
#[allow(clippy::too_many_arguments)]
pub fn build_create_secret_modal(
    response_url: &str,
    initial_expiry_unix: i64,
    initial_text: Option<&str>,
    active_preset: Option<&str>,
    default_delivery: &str,
    prefs_summary: &str,
    upgrade_notice: Option<&UpgradeNotice>,
    expiry_rev: u32,
    delivery_rev: u32,
) -> Value {
    let private_metadata = serde_json::to_string(&ModalMetadata {
        response_url: response_url.to_string(),
        expiry_rev,
        delivery_rev,
    })
    .unwrap_or_default();

    let mut secret_element = json!({
        "type": "plain_text_input",
        "action_id": SECRET_TEXT_ACTION_ID,
        "multiline": true,
        "max_length": MAX_MODAL_INPUT_CHARS,
        "placeholder": {
            "type": "plain_text",
            "text": "Paste a password, API key, or recovery code..."
        }
    });
    if let Some(text) = initial_text.filter(|s| !s.is_empty()) {
        secret_element["initial_value"] = Value::String(text.to_string());
    }

    let mut quick_expiry_select = json!({
        "type": "static_select",
        "action_id": ACTION_EXPIRY_PRESET_SELECT,
        "placeholder": {
            "type": "plain_text",
            "text": "Set to..."
        },
        "options": expiry_preset_options()
    });
    if let Some(preset) = active_preset {
        quick_expiry_select["initial_option"] = expiry_preset_option(preset);
    }

    let mut blocks = vec![
        json!({
            "type": "input",
            "block_id": SECRET_TEXT_BLOCK_ID,
            "label": {
                "type": "plain_text",
                "text": "Secret message"
            },
            "hint": {
                "type": "plain_text",
                "text": "Max 3,000 chars in Slack's modal (up to 10,000 via instant send or REST API). Deleted after 1 view."
            },
            "element": secret_element
        }),
        json!({
            "type": "input",
            "block_id": SECRET_LABEL_BLOCK_ID,
            "optional": true,
            "label": {
                "type": "plain_text",
                "text": "Label"
            },
            "hint": {
                "type": "plain_text",
                "text": "Shown on the envelope or external link before opening. Do not put secret data here."
            },
            "element": {
                "type": "plain_text_input",
                "action_id": SECRET_LABEL_ACTION_ID,
                "max_length": MAX_API_LABEL_CHARS,
                "placeholder": {
                    "type": "plain_text",
                    "text": "e.g. Staging DB password"
                }
            }
        }),
        json!({
            "type": "input",
            "block_id": delivery_mode_block_id(delivery_rev),
            "optional": false,
            "label": {
                "type": "plain_text",
                "text": "Delivery"
            },
            "element": {
                "type": "static_select",
                "action_id": DELIVERY_MODE_ACTION_ID,
                "initial_option": delivery_mode_option(default_delivery),
                "options": delivery_mode_options()
            }
        }),
        json!({
            "type": "input",
            "block_id": expiry_datetime_block_id(expiry_rev),
            "optional": false,
            "label": {
                "type": "plain_text",
                "text": "Expires at"
            },
            "hint": {
                "type": "plain_text",
                "text": "Auto-deletes if unopened (max 30 days)."
            },
            "element": {
                "type": "datetimepicker",
                "action_id": EXPIRY_DATETIME_ACTION_ID,
                "initial_date_time": initial_expiry_unix
            }
        }),
        json!({
            "type": "section",
            "block_id": expiry_presets_block_id(expiry_rev),
            "text": {
                "type": "mrkdwn",
                "text": "*Quick expiry*"
            },
            "accessory": quick_expiry_select
        }),
        json!({
            "type": "divider"
        }),
        json!({
            "type": "section",
            "block_id": PERSONAL_SETTINGS_BLOCK_ID,
            "text": {
                "type": "mrkdwn",
                "text": format!("*Personal settings*\n{prefs_summary}")
            },
            "accessory": {
                "type": "button",
                "action_id": ACTION_OPEN_PREFERENCES,
                "text": {
                    "type": "plain_text",
                    "text": "⚙️ Settings",
                    "emoji": true
                },
                "value": "prefs"
            }
        }),
    ];

    if let Some(notice) = upgrade_notice {
        blocks.push(upgrade_notice_block(notice));
    }

    json!({
        "type": "modal",
        "callback_id": MODAL_CALLBACK_ID,
        "title": {
            "type": "plain_text",
            "text": "Send a Secret"
        },
        "submit": {
            "type": "plain_text",
            "text": "Send"
        },
        "close": {
            "type": "plain_text",
            "text": "Cancel"
        },
        "private_metadata": private_metadata,
        "blocks": blocks
    })
}

/// Builds the stacked preferences modal pushed via `views.push` from the `⚙️ Settings` button.
pub fn build_preferences_modal(
    prefs: &UserPreferences,
    meta: &PreferencesModalMetadata,
    upgrade_notice: Option<&UpgradeNotice>,
    is_admin: bool,
) -> Value {
    let private_metadata = serde_json::to_string(meta).unwrap_or_default();

    let mut blocks = vec![
        json!({
            "type": "input",
            "block_id": PREF_INLINE_MODE_BLOCK_ID,
            "optional": false,
            "label": {
                "type": "plain_text",
                "text": "When typing text after the slash command"
            },
            "element": {
                "type": "static_select",
                "action_id": PREF_INLINE_MODE_ACTION_ID,
                "initial_option": inline_mode_option(prefs.always_open_modal),
                "options": inline_mode_options()
            }
        }),
        json!({
            "type": "input",
            "block_id": PREF_EXPIRY_BLOCK_ID,
            "optional": false,
            "label": {
                "type": "plain_text",
                "text": "Default expiry"
            },
            "element": {
                "type": "static_select",
                "action_id": PREF_EXPIRY_ACTION_ID,
                "initial_option": expiry_preset_option(&prefs.default_expiry_preset),
                "options": expiry_preset_options()
            }
        }),
        json!({
            "type": "input",
            "block_id": PREF_DELIVERY_BLOCK_ID,
            "optional": false,
            "label": {
                "type": "plain_text",
                "text": "Default delivery"
            },
            "element": {
                "type": "static_select",
                "action_id": PREF_DELIVERY_ACTION_ID,
                "initial_option": delivery_mode_option(&prefs.default_delivery),
                "options": delivery_mode_options()
            }
        }),
    ];

    if is_admin {
        blocks.push(json!({ "type": "divider" }));
        blocks.push(json!({
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": "*External API tokens*\nCreate or revoke Bearer tokens and view inbound REST API examples."
            }
        }));
        blocks.push(json!({
            "type": "actions",
            "elements": [
                {
                    "type": "button",
                    "action_id": ACTION_OPEN_API_TOKENS_MODAL,
                    "text": {
                        "type": "plain_text",
                        "text": "Manage Tokens",
                        "emoji": true
                    },
                    "value": "modal"
                },
                {
                    "type": "button",
                    "action_id": ACTION_OPEN_API_DOCS_MODAL,
                    "text": {
                        "type": "plain_text",
                        "text": ":book: API Usage",
                        "emoji": true
                    },
                    "value": "push"
                }
            ]
        }));
    }

    if let Some(notice) = upgrade_notice {
        blocks.push(json!({ "type": "divider" }));
        blocks.push(upgrade_notice_block(notice));
    }

    let footer_text = if is_admin {
        format!("Learn more about Secret Message at <{PROJECT_SITE_URL}|secretmessage.xyz>.")
    } else {
        format!("Need an API token for CI/CD or scripts? Ask a workspace admin. · <{PROJECT_SITE_URL}|secretmessage.xyz>")
    };
    blocks.push(json!({
        "type": "context",
        "elements": [{ "type": "mrkdwn", "text": footer_text }]
    }));

    json!({
        "type": "modal",
        "callback_id": PREFERENCES_MODAL_CALLBACK_ID,
        "title": {
            "type": "plain_text",
            "text": "Personal Settings"
        },
        "submit": {
            "type": "plain_text",
            "text": "Save"
        },
        "close": {
            "type": "plain_text",
            "text": "Cancel"
        },
        "private_metadata": private_metadata,
        "blocks": blocks
    })
}

fn revoke_token_confirm_dialog() -> Value {
    json!({
        "title": {
            "type": "plain_text",
            "text": "Revoke API token?"
        },
        "text": {
            "type": "mrkdwn",
            "text": "Integrations using this token will immediately stop working."
        },
        "confirm": {
            "type": "plain_text",
            "text": "Revoke"
        },
        "deny": {
            "type": "plain_text",
            "text": "Cancel"
        },
        "style": "danger"
    })
}

fn api_token_row_block(token: &ActiveApiTokenSummary, action_id: &str) -> Value {
    let name = escape_slack_mrkdwn(token.name.trim());
    let prefix = escape_slack_mrkdwn_code(token.token_prefix.trim());
    let last_used = match token.last_used_at {
        Some(ts) => {
            format!("Last used <!date^{ts}^{{date_short_pretty}} at {{time}}|timestamp {ts}>")
        }
        None => "Never used".to_string(),
    };
    let expiry_part = match token.expires_at {
        Some(exp) => format!(" · Expires <!date^{exp}^{{date_short_pretty}}|timestamp {exp}>"),
        None => String::new(),
    };
    let scope_part = match token.scope_summary.as_deref().filter(|s| !s.is_empty()) {
        Some(scope) => format!("\nScope: {}", escape_slack_mrkdwn_code(scope)),
        None => String::new(),
    };
    json!({
        "type": "section",
        "text": {
            "type": "mrkdwn",
            "text": format!(
                "*{name}* · `{prefix}...`\nCreated <!date^{}^{{date_short_pretty}}|timestamp {}> · {last_used}{expiry_part}{scope_part}",
                token.created_at, token.created_at
            )
        },
        "accessory": {
            "type": "button",
            "style": "danger",
            "action_id": action_id,
            "text": {
                "type": "plain_text",
                "text": "Revoke",
                "emoji": true
            },
            "value": token.token_id,
            "confirm": revoke_token_confirm_dialog()
        }
    })
}

fn api_token_admin_hint(admin_restricted: bool) -> &'static str {
    if admin_restricted {
        "Restricted to configured workspace admins."
    } else {
        "Restricted to Slack workspace admins/owners. Set ADMIN_USER_IDS in Worker vars to override."
    }
}

fn api_token_name_input_block() -> Value {
    json!({
        "type": "input",
        "block_id": API_TOKEN_NAME_BLOCK_ID,
        "optional": false,
        "label": {
            "type": "plain_text",
            "text": "New token name"
        },
        "hint": {
            "type": "plain_text",
            "text": "Shown as the non-spoofable sender on secrets delivered by this token."
        },
        "element": {
            "type": "plain_text_input",
            "action_id": API_TOKEN_NAME_ACTION_ID,
            "max_length": MAX_API_TOKEN_NAME_CHARS,
            "placeholder": {
                "type": "plain_text",
                "text": "e.g. GitHub Actions, PagerDuty"
            }
        }
    })
}

fn api_token_create_input_blocks() -> Vec<Value> {
    vec![
        api_token_name_input_block(),
        json!({
            "type": "input",
            "block_id": API_TOKEN_EXPIRY_BLOCK_ID,
            "optional": false,
            "label": {
                "type": "plain_text",
                "text": "Token expiration"
            },
            "element": {
                "type": "static_select",
                "action_id": API_TOKEN_EXPIRY_ACTION_ID,
                "initial_option": select_option("90 days", API_TOKEN_EXPIRY_90D),
                "options": [
                    select_option("30 days", API_TOKEN_EXPIRY_30D),
                    select_option("90 days", API_TOKEN_EXPIRY_90D),
                    select_option("1 year", API_TOKEN_EXPIRY_365D),
                    select_option("Never expires", API_TOKEN_EXPIRY_NEVER)
                ]
            }
        }),
        json!({
            "type": "input",
            "block_id": API_TOKEN_MODES_BLOCK_ID,
            "optional": false,
            "label": {
                "type": "plain_text",
                "text": "Allowed delivery modes"
            },
            "element": {
                "type": "static_select",
                "action_id": API_TOKEN_MODES_ACTION_ID,
                "initial_option": select_option("All delivery modes", API_TOKEN_MODES_ALL),
                "options": [
                    select_option("All delivery modes", API_TOKEN_MODES_ALL),
                    select_option("External one-time web links only", "link"),
                    select_option("Slack channels only", "channel"),
                    select_option("Slack DMs only (user / email)", "user,email"),
                    select_option("Slack only (channels & DMs)", "channel,user,email")
                ]
            }
        }),
        json!({
            "type": "input",
            "block_id": API_TOKEN_TARGETS_BLOCK_ID,
            "optional": true,
            "label": {
                "type": "plain_text",
                "text": "Allowed Slack targets"
            },
            "hint": {
                "type": "plain_text",
                "text": "Optional comma-separated channel IDs/names, user IDs, or emails. Leave blank for any target."
            },
            "element": {
                "type": "plain_text_input",
                "action_id": API_TOKEN_TARGETS_ACTION_ID,
                "max_length": 500,
                "placeholder": {
                    "type": "plain_text",
                    "text": "e.g. C0123ABCD, #ops-alerts"
                }
            }
        }),
    ]
}

/// Builds the stacked modal listing active REST API tokens with inline creation and revocation.
pub fn build_api_tokens_modal(
    tokens: &[ActiveApiTokenSummary],
    api_endpoint: &str,
    admin_restricted: bool,
    status_banner: Option<&str>,
) -> Value {
    let escaped_endpoint = escape_slack_mrkdwn_code(api_endpoint);
    let mut blocks = Vec::new();

    if let Some(banner) = status_banner.filter(|s| !s.is_empty()) {
        blocks.push(json!({
            "type": "context",
            "elements": [{ "type": "mrkdwn", "text": banner }]
        }));
    }

    blocks.extend(api_token_create_input_blocks());
    blocks.push(json!({
        "type": "context",
        "elements": [{
            "type": "mrkdwn",
            "text": format!("Endpoint: `POST {escaped_endpoint}` · Targets: `channel`, `user`, `email`, or `\"link\": true` · {}", api_token_admin_hint(admin_restricted))
        }]
    }));
    blocks.push(json!({ "type": "divider" }));
    blocks.push(json!({
        "type": "section",
        "text": {
            "type": "mrkdwn",
            "text": "*Active tokens*"
        }
    }));

    if tokens.is_empty() {
        blocks.push(json!({
            "type": "context",
            "elements": [{ "type": "mrkdwn", "text": "No active API tokens yet." }]
        }));
    } else {
        for token in tokens.iter().take(MAX_UI_API_TOKENS) {
            blocks.push(api_token_row_block(token, ACTION_MODAL_REVOKE_API_TOKEN));
        }
        if tokens.len() >= MAX_UI_API_TOKENS {
            blocks.push(json!({
                "type": "context",
                "elements": [{ "type": "mrkdwn", "text": "Showing the 20 newest active tokens." }]
            }));
        }
    }

    json!({
        "type": "modal",
        "callback_id": API_TOKENS_MODAL_CALLBACK_ID,
        "title": {
            "type": "plain_text",
            "text": "External API Tokens"
        },
        "submit": {
            "type": "plain_text",
            "text": "Create Token"
        },
        "close": {
            "type": "plain_text",
            "text": "Close"
        },
        "blocks": blocks
    })
}

/// Builds a lightweight modal opened from App Home to create a new REST API token.
pub fn build_create_api_token_modal(api_endpoint: &str) -> Value {
    let escaped_endpoint = escape_slack_mrkdwn_code(api_endpoint);
    let mut blocks = api_token_create_input_blocks();
    blocks.push(json!({
        "type": "context",
        "elements": [{
            "type": "mrkdwn",
            "text": format!("Send secrets with `POST {escaped_endpoint}` using `Authorization: Bearer sm_...`. Only a SHA-256 hash is stored in D1.")
        }]
    }));
    json!({
        "type": "modal",
        "callback_id": CREATE_API_TOKEN_MODAL_CALLBACK_ID,
        "title": {
            "type": "plain_text",
            "text": "Create API Token"
        },
        "submit": {
            "type": "plain_text",
            "text": "Create Token"
        },
        "close": {
            "type": "plain_text",
            "text": "Cancel"
        },
        "blocks": blocks
    })
}

fn sanitize_example_target(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !matches!(c, '"' | '\'' | '\\' | '`') && !c.is_control())
        .collect();
    escape_slack_mrkdwn_code(&cleaned)
}

fn api_quick_start_target_json(
    allowed_modes: Option<&str>,
    allowed_targets: Option<&str>,
) -> String {
    let modes: Vec<String> = allowed_modes
        .map(|raw| {
            raw.split(',')
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let targets: Vec<&str> = allowed_targets
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let mode_allowed = |m: &str| modes.is_empty() || modes.iter().any(|x| x == m);

    if modes.len() == 1 && modes[0] == "link" {
        return "\"link\":true".to_string();
    }

    for target in &targets {
        if (target.starts_with('U') || target.starts_with('W'))
            && !target.contains('@')
            && mode_allowed("user")
        {
            return format!("\"user\":\"{}\"", sanitize_example_target(target));
        }
        if target.contains('@') && mode_allowed("email") {
            return format!("\"email\":\"{}\"", sanitize_example_target(target));
        }
        if mode_allowed("channel") {
            return format!("\"channel\":\"{}\"", sanitize_example_target(target));
        }
    }

    if !modes.is_empty() {
        if mode_allowed("channel") {
            return "\"channel\":\"C0123ABCD\"".to_string();
        }
        if mode_allowed("user") {
            return "\"user\":\"U0123ABCD\"".to_string();
        }
        if mode_allowed("email") {
            return "\"email\":\"alex@example.com\"".to_string();
        }
        return "\"link\":true".to_string();
    }

    "\"channel\":\"C0123ABCD\"".to_string()
}

/// Builds the one-time ephemeral modal showing a newly minted raw bearer token.
#[allow(clippy::too_many_arguments)]
pub fn build_api_token_created_modal(
    token_id: &str,
    name: &str,
    raw_token: &str,
    api_endpoint: &str,
    expires_at: Option<i64>,
    scope_summary: Option<&str>,
    allowed_modes: Option<&str>,
    allowed_targets: Option<&str>,
) -> Value {
    let escaped_name = escape_slack_mrkdwn(name.trim());
    let escaped_id = escape_slack_mrkdwn_code(token_id.trim());
    let escaped_endpoint = escape_slack_mrkdwn_code(api_endpoint);
    let mut meta_text = format!("Token ID: `{escaped_id}`");
    if let Some(exp) = expires_at {
        meta_text.push_str(&format!(
            " · Expires <!date^{exp}^{{date_short_pretty}}|timestamp {exp}>"
        ));
    }
    if let Some(scope) = scope_summary.filter(|s| !s.is_empty()) {
        meta_text.push_str(&format!(" · {}", escape_slack_mrkdwn_code(scope)));
    }
    let target_json = api_quick_start_target_json(allowed_modes, allowed_targets);
    let curl_example = format!(
        "curl -X POST {escaped_endpoint} \\\n  -H \"Authorization: Bearer $SECRETMESSAGE_TOKEN\" \\\n  -H \"Content-Type: application/json\" \\\n  -d '{{\"secret\":\"...\",{target_json}}}'"
    );

    json!({
        "type": "modal",
        "callback_id": API_TOKEN_CREATED_MODAL_CALLBACK_ID,
        "title": {
            "type": "plain_text",
            "text": "API Token Created"
        },
        "close": {
            "type": "plain_text",
            "text": "Done"
        },
        "blocks": [
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": format!(":key: *API token created for {escaped_name}*\nCopy and store this bearer token now — only its SHA-256 hash is stored in D1 and it will *never* be shown again.")
                }
            },
            {
                "type": "section",
                "block_id": API_TOKEN_VALUE_BLOCK_ID,
                "text": {
                    "type": "mrkdwn",
                    "text": format!("*Bearer token (copy now)*\n```{raw_token}```")
                }
            },
            {
                "type": "context",
                "elements": [{
                    "type": "mrkdwn",
                    "text": "Select and copy the token above. Tap Done once saved — closing does not re-send the token. For high-privilege integrations, prefer `./scripts/api-token.sh` so raw tokens never traverse Slack."
                }]
            },
            {
                "type": "context",
                "elements": [{
                    "type": "mrkdwn",
                    "text": meta_text
                }]
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": format!("*Quick start*\n```{curl_example}```")
                }
            },
            {
                "type": "context",
                "elements": [{
                    "type": "mrkdwn",
                    "text": "Targets: `channel`, `user`, `email`, or `\"link\": true` · Optional: `label`, `expires_in_seconds`, `expires_at` · Open *📖 API Usage* on App Home anytime for full examples & `DELETE` revocation."
                }]
            }
        ]
    })
}

/// Builds the read-only modal documenting all inbound REST API delivery modes and options.
pub fn build_api_docs_modal(api_endpoint: &str) -> Value {
    let escaped_endpoint = escape_slack_mrkdwn_code(api_endpoint);
    let slack_targets_text = format!(
        "*Delivery targets (Slack)*\nPass exactly one target per request:\n\n• *Channel* (`C...`/`G...` ID recommended for private channels, or `#name`):\n```curl -X POST {escaped_endpoint} \\\n  -H \"Authorization: Bearer $TOKEN\" \\\n  -H \"Content-Type: application/json\" \\\n  -d '{{\"secret\":\"temp-pw\",\"channel\":\"C0123ABCD\"}}'```\n• *User DM* (`U...`/`W...`):\n```curl -X POST {escaped_endpoint} \\\n  -H \"Authorization: Bearer $TOKEN\" \\\n  -H \"Content-Type: application/json\" \\\n  -d '{{\"secret\":\"temp-pw\",\"user\":\"U0123ABCD\"}}'```\n• *Email lookup DM*:\n```curl -X POST {escaped_endpoint} \\\n  -H \"Authorization: Bearer $TOKEN\" \\\n  -H \"Content-Type: application/json\" \\\n  -d '{{\"secret\":\"temp-pw\",\"email\":\"alex@example.com\"}}'```"
    );
    let web_link_text = format!(
        "*Delivery target (External one-time web link)*\nReturns a bot-safe URL (`{{\"ok\":true,\"id_hash\":\"...\",\"url\":\".../s#...\",\"expires_at\":...}}`):\n```curl -X POST {escaped_endpoint} \\\n  -H \"Authorization: Bearer $TOKEN\" \\\n  -H \"Content-Type: application/json\" \\\n  -d '{{\"secret\":\"temp-pw\",\"link\":true}}'```"
    );
    let revocation_text = format!(
        "*Responses & revocation*\n• Slack delivery returns HTTP `201` with `{{\"ok\":true,\"id_hash\":\"...\",\"channel\":\"...\",\"ts\":\"...\",\"expires_at\":...}}`.\n• Revoke an unopened secret created by the same token:\n```curl -X DELETE {escaped_endpoint}/<id_hash> \\\n  -H \"Authorization: Bearer $TOKEN\"```"
    );

    json!({
        "type": "modal",
        "callback_id": API_DOCS_MODAL_CALLBACK_ID,
        "title": {
            "type": "plain_text",
            "text": "Inbound API Usage"
        },
        "close": {
            "type": "plain_text",
            "text": "Close"
        },
        "blocks": [
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": format!("*Endpoint & authentication*\n`POST {escaped_endpoint}`\nHeaders: `Authorization: Bearer sm_...` and `Content-Type: application/json`\nDelivered Slack envelopes always display the token's registered name as the sender (non-spoofable).")
                }
            },
            { "type": "divider" },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": slack_targets_text
                }
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": web_link_text
                }
            },
            { "type": "divider" },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": "*Optional fields & limits*\n• `secret` *(required)*: up to *10,000 characters* (Slack's `/secret` modal is capped at 3,000 by Slack).\n• `label` *(optional)*: up to 140 chars, shown before opening (never put secret data here).\n• `expires_in_seconds` or `expires_at` *(optional)*: Unix seconds, max 30 days (default 7 days).\n• *Lenient types:* string values like `\"link\": \"true\"` and `\"expires_in_seconds\": \"3600\"` are also accepted.\n• *Scoping & limits:* tokens may restrict `allowed_modes`/`allowed_targets`; rate-limited to 60 req / 60s per IP and per token."
                }
            },
            { "type": "divider" },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": revocation_text
                }
            },
            {
                "type": "context",
                "elements": [{
                    "type": "mrkdwn",
                    "text": format!("Manage tokens from the CLI too: `./scripts/api-token.sh create|list|revoke` · <{PROJECT_SITE_URL}|secretmessage.xyz>")
                }]
            }
        ]
    })
}

/// Wraps a replacement modal view in a `response_action: "update"` payload.
pub fn build_modal_view_update_response(view: Value) -> Value {
    json!({
        "response_action": "update",
        "view": view
    })
}

fn github_release_tag_url(tag: &str) -> Option<String> {
    let trimmed = tag.trim();
    parse_semver(trimmed)?;
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+' | '_'))
    {
        return None;
    }
    let normalized = if trimmed.starts_with('v') {
        trimmed.to_string()
    } else if let Some(rest) = trimmed.strip_prefix('V') {
        format!("v{rest}")
    } else {
        format!("v{trimmed}")
    };
    Some(format!("{PROJECT_REPO_URL}/releases/tag/{normalized}"))
}

/// Builds the read-only modal guiding admins through upgrading the Worker software.
pub fn build_upgrade_guide_modal(current_version: &str, latest_release: Option<&str>) -> Value {
    let version_text = match latest_release.map(str::trim).filter(|s| !s.is_empty()) {
        Some(latest) => {
            let escaped = escape_slack_mrkdwn_code(latest);
            if let Some(url) = github_release_tag_url(latest) {
                format!(
                    "*Worker update available:* `v{current_version}` → `{escaped}` (<{url}|release notes>)"
                )
            } else {
                format!("*Worker update available:* `v{current_version}` → `{escaped}`")
            }
        }
        None => format!("*Running:* `v{current_version}`"),
    };

    json!({
        "type": "modal",
        "callback_id": UPGRADE_GUIDE_MODAL_CALLBACK_ID,
        "title": {
            "type": "plain_text",
            "text": "How to Upgrade"
        },
        "close": {
            "type": "plain_text",
            "text": "Close"
        },
        "blocks": [
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": format!("{version_text}\nUpdates take ~15 seconds with zero downtime — existing Worker secrets, D1 data, API tokens, and your Slack app stay untouched.")
                }
            },
            { "type": "divider" },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": "*Option 1 — AI Agent (easiest)*\n```Follow skills/upgrade-secretmessage/SKILL.md to upgrade my secretmessage-hosted Worker to the latest release and verify with scripts/doctor.sh.```"
                }
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": "*Option 2 — Prebuilt CLI (~15s, no Rust needed)*\n```./scripts/deploy-prebuilt.sh```\nUsing a named config for a second workspace? Pass `-c wrangler.local.<slug>.jsonc`."
                }
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": "*Option 3 — GitHub Fork*\nOpen your fork on GitHub and click *Sync fork → Update branch*, or run *Actions → Deploy Fork* in *prebuilt* mode (~15s)."
                }
            },
            { "type": "divider" },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": "*Stay notified (zero noise)*\n• GitHub: *Watch → Custom → Releases* on the repo.\n• Slack RSS app: `/feed subscribe https://github.com/neufeldtech/secretmessage-hosted/releases.atom`"
                }
            },
            {
                "type": "context",
                "elements": [{
                    "type": "mrkdwn",
                    "text": format!("<{PROJECT_REPO_URL}/releases|All releases> · <{PROJECT_SITE_URL}|secretmessage.xyz>")
                }]
            }
        ]
    })
}

/// Builds the Slack App Home tab view showing live user defaults, active external links,
/// and (for admins) external REST API token management and Doctor health controls.
#[allow(clippy::too_many_arguments)]
pub fn build_app_home_view(
    prefs: &UserPreferences,
    active_links: &[ActiveWebSecretSummary],
    api_tokens: Option<AppHomeApiTokens<'_>>,
    doctor: Option<&AppHomeDoctorSummary>,
    command: &str,
    status_banner: Option<&str>,
    upgrade_notice: Option<&UpgradeNotice>,
    version: &str,
) -> Value {
    let escaped_cmd = escape_slack_mrkdwn_code(command);
    let mut blocks = vec![json!({
        "type": "header",
        "text": {
            "type": "plain_text",
            "text": "Secret Message",
            "emoji": true
        }
    })];

    if let Some(banner) = status_banner.filter(|s| !s.is_empty()) {
        blocks.push(json!({
            "type": "context",
            "elements": [
                {
                    "type": "mrkdwn",
                    "text": banner
                }
            ]
        }));
    }

    if let Some(notice) = upgrade_notice {
        blocks.push(upgrade_notice_block(notice));
    }

    blocks.push(json!({
        "type": "section",
        "text": {
            "type": "mrkdwn",
            "text": format!("Send one-time, self-destructing secrets in any channel or DM with `{escaped_cmd}`, or create bot-safe external one-time links for people outside Slack. <{PROJECT_SITE_URL}|Learn more at secretmessage.xyz>")
        }
    }));
    blocks.push(json!({ "type": "divider" }));
    blocks.push(json!({
        "type": "section",
        "text": {
            "type": "mrkdwn",
            "text": "*Personal defaults*\nChanges save automatically and only affect your account."
        }
    }));

    blocks.push(json!({
        "type": "section",
        "text": {
            "type": "mrkdwn",
            "text": format!("*Inline `{escaped_cmd} <text>` behavior*\nChoose whether passing text opens the composer pre-filled or sends immediately.")
        },
        "accessory": {
            "type": "static_select",
            "action_id": ACTION_HOME_PREF_INLINE_MODE,
            "initial_option": inline_mode_option(prefs.always_open_modal),
            "options": inline_mode_options()
        }
    }));

    blocks.push(json!({
        "type": "section",
        "text": {
            "type": "mrkdwn",
            "text": "*Default expiry*\nPre-selected expiration window for new secrets."
        },
        "accessory": {
            "type": "static_select",
            "action_id": ACTION_HOME_PREF_EXPIRY,
            "initial_option": expiry_preset_option(&prefs.default_expiry_preset),
            "options": expiry_preset_options()
        }
    }));

    blocks.push(json!({
        "type": "section",
        "text": {
            "type": "mrkdwn",
            "text": "*Default delivery*\nPost in Slack or generate a bot-safe external one-time link."
        },
        "accessory": {
            "type": "static_select",
            "action_id": ACTION_HOME_PREF_DELIVERY,
            "initial_option": delivery_mode_option(&prefs.default_delivery),
            "options": delivery_mode_options()
        }
    }));

    blocks.push(json!({ "type": "divider" }));
    blocks.push(json!({
        "type": "section",
        "text": {
            "type": "mrkdwn",
            "text": "*Active external one-time links*"
        }
    }));

    if active_links.is_empty() {
        blocks.push(json!({
            "type": "context",
            "elements": [
                {
                    "type": "mrkdwn",
                    "text": "You have no active unopened external links."
                }
            ]
        }));
    } else {
        for link in active_links.iter().take(15) {
            let label = match link.label.as_deref() {
                Some(l) if !l.trim().is_empty() => format!("*{}*", escape_slack_mrkdwn(l.trim())),
                _ => "_Untitled external link_".to_string(),
            };
            let notify_suffix = if link.notify_on_open {
                " · DM on open"
            } else {
                ""
            };
            blocks.push(json!({
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": format!(
                        "{label}\nExpires <!date^{}^{{date_pretty}} at {{time}}|timestamp {}>{notify_suffix}",
                        link.expires_at, link.expires_at
                    )
                },
                "accessory": {
                    "type": "button",
                    "style": "danger",
                    "action_id": ACTION_HOME_REVOKE_WEB_SECRET,
                    "text": {
                        "type": "plain_text",
                        "text": "Revoke",
                        "emoji": true
                    },
                    "value": link.id_hash
                }
            }));
        }
    }

    if let Some(api) = api_tokens {
        let escaped_endpoint = escape_slack_mrkdwn_code(api.api_endpoint);
        blocks.push(json!({ "type": "divider" }));
        blocks.push(json!({
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": format!("*External API tokens*\nDeliver burn-on-read secrets via `POST {escaped_endpoint}` to a Slack channel, user DM, email, or one-time web link.")
            }
        }));
        blocks.push(json!({
            "type": "actions",
            "elements": [
                {
                    "type": "button",
                    "style": "primary",
                    "action_id": ACTION_OPEN_CREATE_API_TOKEN_MODAL,
                    "text": {
                        "type": "plain_text",
                        "text": "+ Create Token",
                        "emoji": true
                    },
                    "value": "home"
                },
                {
                    "type": "button",
                    "action_id": ACTION_OPEN_API_DOCS_MODAL,
                    "text": {
                        "type": "plain_text",
                        "text": ":book: API Usage",
                        "emoji": true
                    },
                    "value": "home"
                }
            ]
        }));
        blocks.push(json!({
            "type": "context",
            "elements": [{
                "type": "mrkdwn",
                "text": api_token_admin_hint(api.admin_restricted)
            }]
        }));
        if api.tokens.is_empty() {
            blocks.push(json!({
                "type": "context",
                "elements": [{ "type": "mrkdwn", "text": "No active API tokens yet." }]
            }));
        } else {
            for token in api.tokens.iter().take(MAX_UI_API_TOKENS) {
                blocks.push(api_token_row_block(token, ACTION_HOME_REVOKE_API_TOKEN));
            }
            if api.tokens.len() >= MAX_UI_API_TOKENS {
                blocks.push(json!({
                    "type": "context",
                    "elements": [{ "type": "mrkdwn", "text": "Showing the 20 newest active tokens." }]
                }));
            }
        }
    } else {
        blocks.push(json!({ "type": "divider" }));
        blocks.push(json!({
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": format!("*External API tokens*\nNeed to send burn-on-read secrets into Slack from GitHub Actions, PagerDuty, or scripts? Ask a workspace admin (or whoever installed this app) to create a scoped API token for you. <{PROJECT_SITE_URL}|See what Secret Message can do>")
            }
        }));
    }

    if let Some(doc) = doctor {
        let version_line = match doc.latest_release.as_deref() {
            Some(latest) if doc.update_available => {
                let escaped = escape_slack_mrkdwn_code(latest);
                if let Some(url) = github_release_tag_url(latest) {
                    format!(
                        "• *Version:* `v{version}` — :arrow_up: `{escaped}` available (<{url}|release notes>)"
                    )
                } else {
                    format!("• *Version:* `v{version}` — :arrow_up: `{escaped}` available")
                }
            }
            Some(_) => {
                if let Some(url) = github_release_tag_url(version) {
                    format!(
                        "• *Version:* `v{version}` — :white_check_mark: up to date (<{url}|release notes>)"
                    )
                } else {
                    format!("• *Version:* `v{version}` — :white_check_mark: up to date")
                }
            }
            None => format!("• *Version:* `v{version}`"),
        };
        let scopes_line = if doc.missing_scopes.is_empty() {
            format!(
                "• *Scopes:* `{}/{}` granted",
                doc.scopes_granted, doc.scopes_required
            )
        } else {
            let missing = doc
                .missing_scopes
                .iter()
                .map(|s| format!("`{s}`"))
                .collect::<Vec<_>>()
                .join(", ");
            format!("• *Scopes:* :warning: Missing {missing}")
        };
        let events_line = if doc.events_verified {
            "• *Events (`/events`):* Verified".to_string()
        } else {
            "• *Events (`/events`):* :warning: Not verified — Event Subscriptions → Retry → Save"
                .to_string()
        };
        let home_line = match doc.home_tab_enabled {
            Some(false) => " · App Home disabled",
            _ => "",
        };
        let token_label = match doc.token_source {
            Some("oauth_d1") => "OAuth (encrypted D1)",
            Some("worker_secret") => "Worker secret",
            _ => "Missing",
        };
        let auth_suffix = match doc.live_auth_ok {
            Some(true) => " · `auth.test` OK",
            Some(false) => " · :x: `auth.test` disconnected",
            None => "",
        };
        let team_label = if doc.team_pinned {
            "`ALLOWED_TEAM_ID` pinned"
        } else {
            "`ALLOWED_TEAM_ID` unset"
        };
        let admin_label = if doc.admin_restricted {
            "`ADMIN_USER_IDS` allowlist"
        } else {
            "Slack workspace admins"
        };
        let phone_label = match (doc.oauth_configured, doc.manifest_sync_configured) {
            (true, true) => "OAuth + Manifest Sync",
            (true, false) => "OAuth",
            (false, true) => "Manifest Sync",
            (false, false) => "manual upgrades",
        };
        let icon_line = match doc.custom_icon_set {
            Some(true) => "• *App icon:* Custom logo uploaded",
            Some(false) => {
                "• *App icon:* :warning: Default Slack robot — download the PNG & upload under Basic Information → Display Information"
            }
            None => "• *App icon:* Not checked yet (tap Run Doctor)",
        };
        let key_line = if doc.weak_encryption_key {
            "\n• *Encryption key:* :warning: Shorter than 32 bytes — rotate to a 32-byte random key (`openssl rand -base64 32`) using `APP_ENCRYPTION_KEY_PREV`"
        } else {
            ""
        };

        blocks.push(json!({ "type": "divider" }));
        blocks.push(json!({
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": format!(
                    "*App health (Doctor)*\n{version_line}\n{scopes_line}\n{events_line}{home_line}\n{icon_line}\n• *Bot token:* {token_label}{auth_suffix}\n• *Hardening:* {team_label} · {admin_label} · {phone_label}{key_line}"
                )
            },
            "accessory": {
                "type": "button",
                "action_id": ACTION_HOME_RUN_DOCTOR,
                "text": {
                    "type": "plain_text",
                    "text": "🩺 Run Doctor",
                    "emoji": true
                },
                "value": "doctor"
            }
        }));
        let mut doctor_actions: Vec<Value> = Vec::new();
        if doc.update_available {
            doctor_actions.push(json!({
                "type": "button",
                "style": "primary",
                "action_id": ACTION_OPEN_UPGRADE_GUIDE_MODAL,
                "text": {
                    "type": "plain_text",
                    "text": ":arrow_up: How to Upgrade",
                    "emoji": true
                },
                "value": doc.latest_release.as_deref().unwrap_or("")
            }));
        }
        if doc.custom_icon_set != Some(true)
            && !doc.logo_download_url.is_empty()
            && !doc.display_settings_url.is_empty()
        {
            doctor_actions.push(json!({
                "type": "button",
                "action_id": ACTION_OPEN_LOGO_DOWNLOAD,
                "text": {
                    "type": "plain_text",
                    "text": "Download Logo PNG",
                    "emoji": true
                },
                "url": doc.logo_download_url
            }));
            doctor_actions.push(json!({
                "type": "button",
                "action_id": ACTION_OPEN_APP_SETTINGS,
                "text": {
                    "type": "plain_text",
                    "text": "Open Display Settings",
                    "emoji": true
                },
                "url": doc.display_settings_url
            }));
        }
        if !doctor_actions.is_empty() {
            blocks.push(json!({
                "type": "actions",
                "elements": doctor_actions
            }));
        }
    }

    blocks.push(json!({
        "type": "context",
        "elements": [
            {
                "type": "mrkdwn",
                "text": format!("Secret Message `v{version}` · Also available via *⚙️ Settings* inside `{escaped_cmd}` · <{PROJECT_SITE_URL}|secretmessage.xyz>")
            }
        ]
    }));

    json!({
        "type": "home",
        "blocks": blocks
    })
}

/// Builds a Slack modal inline-validation error response.
pub fn build_modal_validation_errors(errors: &[(&str, &str)]) -> Value {
    let mut map = Map::new();
    for (block_id, msg) in errors {
        map.insert((*block_id).to_string(), Value::String((*msg).to_string()));
    }
    json!({
        "response_action": "errors",
        "errors": Value::Object(map)
    })
}

fn escape_slack_mrkdwn(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '*' => out.push('∗'),
            '`' => out.push('ˋ'),
            '~' => out.push('∼'),
            '_' => out.push('ˍ'),
            _ => out.push(ch),
        }
    }
    out
}

fn escape_slack_mrkdwn_code(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '`' => out.push('ˋ'),
            _ => out.push(ch),
        }
    }
    out
}

fn build_envelope_attachment(
    sender_mrkdwn: &str,
    sender_plain: &str,
    label: Option<&str>,
    secret_id: &str,
    expires_at_unix: i64,
) -> Value {
    let header = match label {
        Some(l) if !l.is_empty() => format!(
            ":lock: *{sender_mrkdwn} sent a secret message*\n{}",
            escape_slack_mrkdwn(l)
        ),
        _ => format!(":lock: *{sender_mrkdwn} sent a secret message*"),
    };
    let fallback = match label {
        Some(l) if !l.is_empty() => format!("{sender_plain} sent a secret message: {l}"),
        _ => format!("{sender_plain} sent a secret message"),
    };

    json!({
        "color": ACCENT_COLOR,
        "fallback": fallback,
        "blocks": [
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": header
                }
            },
            {
                "type": "actions",
                "elements": [
                    {
                        "type": "button",
                        "style": "primary",
                        "action_id": ACTION_READ_SECRET,
                        "text": {
                            "type": "plain_text",
                            "text": ":envelope: Read message",
                            "emoji": true
                        },
                        "value": secret_id
                    }
                ]
            },
            {
                "type": "context",
                "elements": [
                    {
                        "type": "mrkdwn",
                        "text": format!("One-time message · Expires <!date^{expires_at_unix}^{{date_pretty}} at {{time}}|timestamp {expires_at_unix}>")
                    }
                ]
            }
        ]
    })
}

/// Builds the channel "envelope" message wrapping Block Kit blocks inside a colored attachment.
pub fn build_secret_envelope(
    sender_user_id: &str,
    sender_user_name: &str,
    label: Option<&str>,
    secret_id: &str,
    expires_at_unix: i64,
) -> Value {
    let sender_label = if !sender_user_id.is_empty() {
        format!("<@{sender_user_id}>")
    } else if !sender_user_name.is_empty() {
        escape_slack_mrkdwn(sender_user_name)
    } else {
        "Someone".to_string()
    };

    let sender_plain = if !sender_user_name.is_empty() {
        sender_user_name
    } else {
        "Someone"
    };

    json!({
        "response_type": "in_channel",
        "attachments": [
            build_envelope_attachment(&sender_label, sender_plain, label, secret_id, expires_at_unix)
        ]
    })
}

/// Builds an ephemeral Slack response containing a newly created one-time external link.
pub fn build_web_link_ephemeral(
    url: &str,
    label: Option<&str>,
    id_hash: &str,
    expires_at_unix: i64,
    notify_on_open: bool,
    missing_dm_scopes: bool,
    upgrade_url: Option<&str>,
) -> Value {
    let header = match label {
        Some(l) if !l.is_empty() => format!(
            ":link: *One-time external link ready*\n{}",
            escape_slack_mrkdwn(l)
        ),
        _ => ":link: *One-time external link ready*".to_string(),
    };
    let notify_suffix = if notify_on_open && !missing_dm_scopes {
        " · You'll get a DM when opened"
    } else {
        ""
    };

    let mut action_elements = vec![
        json!({
            "type": "button",
            "style": "danger",
            "action_id": ACTION_REVOKE_SECRET,
            "text": {
                "type": "plain_text",
                "text": ":wastebasket: Revoke link",
                "emoji": true
            },
            "value": id_hash
        }),
        json!({
            "type": "button",
            "action_id": ACTION_DELETE_EPHEMERAL,
            "text": {
                "type": "plain_text",
                "text": "Dismiss",
                "emoji": true
            },
            "value": "delete"
        }),
    ];

    let mut blocks = vec![
        json!({
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": format!("{header}\n`{url}`")
            }
        }),
        json!({
            "type": "context",
            "elements": [
                {
                    "type": "mrkdwn",
                    "text": format!("One-time link · Expires <!date^{expires_at_unix}^{{date_pretty}} at {{time}}|timestamp {expires_at_unix}>{notify_suffix}")
                }
            ]
        }),
    ];

    if notify_on_open && missing_dm_scopes {
        blocks.push(json!({
            "type": "context",
            "elements": [
                {
                    "type": "mrkdwn",
                    "text": ":warning: DM-on-open alerts require updated Slack permissions and won't deliver until an admin updates the app."
                }
            ]
        }));
        if let Some(u) = upgrade_url.filter(|s| !s.is_empty()) {
            action_elements.push(json!({
                "type": "button",
                "style": "primary",
                "action_id": ACTION_OPEN_UPGRADE_URL,
                "text": {
                    "type": "plain_text",
                    "text": "Update App",
                    "emoji": true
                },
                "url": u
            }));
        }
    }

    blocks.push(json!({
        "type": "actions",
        "elements": action_elements
    }));

    json!({
        "response_type": "ephemeral",
        "attachments": [
            {
                "color": ACCENT_COLOR,
                "fallback": "One-time external link ready",
                "blocks": blocks
            }
        ]
    })
}

/// Builds an ephemeral prompt telling an admin/user the Slack bot token needs reconnecting.
pub fn build_token_reconnect_ephemeral(upgrade_url: Option<&str>) -> Value {
    let body = if upgrade_url.filter(|s| !s.is_empty()).is_some() {
        "*:warning: Slack connection needs reconnecting*\nThe stored Slack bot token was revoked or invalidated (often after a workspace reinstall). Reconnect the app to restore `/secret`."
    } else {
        "*:warning: Slack connection needs reconnecting*\nThe stored Slack bot token was revoked or invalidated (often after a workspace reinstall). Ask a workspace admin (or update `SLACK_BOT_TOKEN` via Wrangler / set `ADMIN_USER_IDS`) to reconnect the app."
    };
    let mut blocks = vec![json!({
        "type": "section",
        "text": {
            "type": "mrkdwn",
            "text": body
        }
    })];
    if let Some(u) = upgrade_url.filter(|s| !s.is_empty()) {
        blocks.push(json!({
            "type": "actions",
            "elements": [
                {
                    "type": "button",
                    "style": "primary",
                    "action_id": ACTION_OPEN_UPGRADE_URL,
                    "text": {
                        "type": "plain_text",
                        "text": "Reconnect App",
                        "emoji": true
                    },
                    "url": u
                }
            ]
        }));
    }

    json!({
        "response_type": "ephemeral",
        "attachments": [
            {
                "color": ERROR_COLOR,
                "fallback": "Slack connection needs reconnecting",
                "blocks": blocks
            }
        ]
    })
}

/// Builds an ephemeral replacement message confirming whether an external link was revoked.
pub fn build_revoked_ephemeral(revoked: bool) -> Value {
    let (title, body, color) = if revoked {
        (
            ":wastebasket: External link revoked",
            "This secret has been deleted and can no longer be opened.",
            ACCENT_COLOR,
        )
    } else {
        (
            ":question: Link already closed",
            "This secret was already opened, revoked, or expired.",
            ERROR_COLOR,
        )
    };

    json!({
        "response_type": "ephemeral",
        "replace_original": true,
        "attachments": [
            {
                "color": color,
                "fallback": format!("{title}: {body}"),
                "blocks": [
                    {
                        "type": "section",
                        "text": {
                            "type": "mrkdwn",
                            "text": format!("*{title}*\n{body}")
                        }
                    }
                ]
            }
        ]
    })
}

/// Builds a `chat.postMessage` DM notifying the sender that their external link was opened.
pub fn build_web_opened_notification(
    channel: &str,
    label: Option<&str>,
    opened_at_unix: i64,
) -> Value {
    let desc = match label {
        Some(l) if !l.is_empty() => format!(" (*{}*)", escape_slack_mrkdwn(l)),
        _ => String::new(),
    };
    let text = format!(
        ":white_check_mark: Your external secret link{desc} was opened <!date^{opened_at_unix}^{{date_pretty}} at {{time}}|at timestamp {opened_at_unix}> and permanently deleted."
    );
    json!({
        "channel": channel,
        "text": text
    })
}

/// Builds a `chat.postMessage` payload for REST API deliveries with non-spoofable token attribution.
pub fn build_api_secret_chat_message(
    channel: &str,
    token_name: &str,
    label: Option<&str>,
    secret_id: &str,
    expires_at_unix: i64,
) -> Value {
    let plain_name = if token_name.trim().is_empty() {
        "API integration"
    } else {
        token_name.trim()
    };
    let mrkdwn_name = escape_slack_mrkdwn(plain_name);

    json!({
        "channel": channel,
        "attachments": [
            build_envelope_attachment(&mrkdwn_name, plain_name, label, secret_id, expires_at_unix)
        ]
    })
}

/// Builds the ephemeral revealed secret message with plain-text chunking up to 10,000 chars.
pub fn build_revealed_secret_ephemeral(secret_text: &str) -> Value {
    let mut blocks = vec![json!({
        "type": "section",
        "text": {
            "type": "mrkdwn",
            "text": "*:unlock: Secret message*"
        }
    })];

    for chunk in chunk_secret_text(secret_text, MAX_BLOCK_TEXT_CHARS) {
        blocks.push(json!({
            "type": "section",
            "text": {
                "type": "plain_text",
                "text": chunk,
                "emoji": false
            }
        }));
    }

    blocks.push(json!({
        "type": "context",
        "elements": [
            {
                "type": "mrkdwn",
                "text": "This secret has been permanently deleted from storage. It is only visible to you and will disappear when Slack reloads."
            }
        ]
    }));

    blocks.push(json!({
        "type": "actions",
        "elements": [
            {
                "type": "button",
                "style": "danger",
                "action_id": ACTION_DELETE_EPHEMERAL,
                "text": {
                    "type": "plain_text",
                    "text": ":x: Delete message",
                    "emoji": true
                },
                "value": "delete"
            }
        ]
    }));

    json!({
        "response_type": "ephemeral",
        "replace_original": false,
        "attachments": [
            {
                "color": ACCENT_COLOR,
                "fallback": "Secret message",
                "blocks": blocks
            }
        ]
    })
}

/// Builds a Block Kit ephemeral error message.
pub fn build_error_ephemeral(title: &str, message: &str) -> Value {
    json!({
        "response_type": "ephemeral",
        "attachments": [
            {
                "color": ERROR_COLOR,
                "fallback": format!("{title}: {message}"),
                "blocks": [
                    {
                        "type": "section",
                        "text": {
                            "type": "mrkdwn",
                            "text": format!("*{title}*\n{message}")
                        }
                    }
                ]
            }
        ]
    })
}

/// Builds a Slack `response_url` payload that deletes the source message.
pub fn build_delete_original() -> Value {
    json!({
        "delete_original": true
    })
}

/// Splits UTF-8 text into contiguous chunks of at most `max_chars` Unicode scalar values.
///
/// Prefers breaking after a newline or whitespace in the second half of the window so
/// formatting stays readable while guaranteeing `chunks.concat() == input`.
pub fn chunk_secret_text(input: &str, max_chars: usize) -> Vec<String> {
    if input.is_empty() {
        return vec![String::new()];
    }
    let limit = max_chars.max(1);
    let mut chunks = Vec::new();
    let mut remaining = input;

    while !remaining.is_empty() {
        let total_chars = remaining.chars().count();
        if total_chars <= limit {
            chunks.push(remaining.to_string());
            break;
        }

        let min_break = limit / 2;
        let mut last_newline_end: Option<usize> = None;
        let mut last_ws_end: Option<usize> = None;
        let mut hard_end: usize = remaining.len();

        for (char_idx, (byte_idx, ch)) in remaining.char_indices().enumerate() {
            if char_idx == limit {
                hard_end = byte_idx;
                break;
            }
            if char_idx + 1 >= min_break {
                let end = byte_idx + ch.len_utf8();
                if ch == '\n' {
                    last_newline_end = Some(end);
                } else if ch.is_whitespace() {
                    last_ws_end = Some(end);
                }
            }
        }

        let split_at = last_newline_end.or(last_ws_end).unwrap_or(hard_end);
        chunks.push(remaining[..split_at].to_string());
        remaining = &remaining[split_at..];
    }

    chunks
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::MAX_SECRET_CHARS;

    #[test]
    fn chunks_10k_ascii_and_unicode_without_loss() {
        let ascii = format!(
            "{}\n{}\n{}",
            "a".repeat(2_800),
            "b".repeat(3_500),
            "c".repeat(3_698)
        );
        assert_eq!(ascii.chars().count(), 10_000);
        let chunks = chunk_secret_text(&ascii, MAX_BLOCK_TEXT_CHARS);
        assert!(chunks.len() >= 4);
        assert_eq!(chunks.concat(), ascii);
        for c in &chunks {
            assert!(c.chars().count() <= MAX_BLOCK_TEXT_CHARS);
        }

        let emojis = "🔐".repeat(MAX_SECRET_CHARS);
        let emoji_chunks = chunk_secret_text(&emojis, MAX_BLOCK_TEXT_CHARS);
        assert_eq!(emoji_chunks.concat(), emojis);
        for c in &emoji_chunks {
            assert!(c.chars().count() <= MAX_BLOCK_TEXT_CHARS);
        }
    }

    #[test]
    fn revealed_secret_uses_plain_text_sections_under_slack_limit() {
        let secret = format!("<!channel> *bold* {}", "x".repeat(9_900));
        let msg = build_revealed_secret_ephemeral(&secret);
        assert_eq!(msg["response_type"], "ephemeral");
        assert_eq!(msg["replace_original"], false);
        assert!(msg.get("text").is_none());
        assert_eq!(msg["attachments"][0]["fallback"], "Secret message");

        let blocks = msg["attachments"][0]["blocks"].as_array().unwrap();
        let mut reconstructed = String::new();
        for block in blocks {
            if block["type"] == "section" && block["text"]["type"] == "plain_text" {
                assert_eq!(block["text"]["emoji"], false);
                let text = block["text"]["text"].as_str().unwrap();
                assert!(text.chars().count() <= 3_000);
                reconstructed.push_str(text);
            }
        }
        assert_eq!(reconstructed, secret);
    }

    #[test]
    fn envelope_uses_block_kit_and_accent_color() {
        let env = build_secret_envelope("U123", "alice", None, "tok_abc", 1_800_000_000);
        assert_eq!(env["response_type"], "in_channel");
        assert!(env.get("text").is_none());
        assert_eq!(
            env["attachments"][0]["fallback"],
            "alice sent a secret message"
        );
        assert_eq!(env["attachments"][0]["color"], "#F38020");
        let blocks = env["attachments"][0]["blocks"].as_array().unwrap();
        assert_eq!(blocks[1]["type"], "actions");
        assert_eq!(blocks[1]["elements"][0]["action_id"], ACTION_READ_SECRET);
        assert_eq!(blocks[1]["elements"][0]["value"], "tok_abc");
    }

    #[test]
    fn modal_sets_max_length_and_metadata() {
        let modal = build_create_secret_modal(
            "https://hooks.slack.com/commands/1",
            1_799_282_640,
            Some("prefilled"),
            Some("7d"),
            DELIVERY_SLACK,
            "7d · Slack · Open modal",
            None,
            0,
            0,
        );
        assert_eq!(modal["callback_id"], MODAL_CALLBACK_ID);
        let max_len = modal["blocks"][0]["element"]["max_length"]
            .as_u64()
            .unwrap();
        assert_eq!(max_len, MAX_MODAL_INPUT_CHARS as u64);
        assert!(max_len <= 3_000);
        assert_eq!(modal["blocks"][0]["element"]["initial_value"], "prefilled");
        assert_eq!(
            modal["blocks"][0]["element"]["placeholder"]["text"],
            "Paste a password, API key, or recovery code..."
        );
        assert_eq!(modal["blocks"][1]["block_id"], SECRET_LABEL_BLOCK_ID);
        assert_eq!(modal["blocks"][1]["optional"], true);
        assert_eq!(modal["blocks"][1]["label"]["text"], "Label");
        assert!(!modal["blocks"][1]["label"]["text"]
            .as_str()
            .unwrap()
            .contains("(optional)"));
        assert_eq!(modal["blocks"][2]["block_id"], "delivery_mode_block_0");
        assert_eq!(modal["blocks"][2]["element"]["type"], "static_select");
        assert_eq!(
            modal["blocks"][2]["element"]["initial_option"]["value"],
            DELIVERY_SLACK
        );
        assert_eq!(modal["blocks"][3]["block_id"], "expiry_datetime_block_0");
        assert_eq!(modal["blocks"][3]["element"]["type"], "datetimepicker");
        assert_eq!(
            modal["blocks"][3]["element"]["initial_date_time"],
            1_799_282_640
        );
        let label = modal["blocks"][3]["label"]["text"].as_str().unwrap();
        assert!(!label.contains("UTC"));
        assert_eq!(
            modal["blocks"][3]["hint"]["text"],
            "Auto-deletes if unopened (max 30 days)."
        );
        assert_eq!(modal["blocks"][4]["type"], "section");
        assert_eq!(modal["blocks"][4]["block_id"], "expiry_presets_block_0");
        assert_eq!(modal["blocks"][4]["accessory"]["type"], "static_select");
        assert_eq!(
            modal["blocks"][4]["accessory"]["action_id"],
            ACTION_EXPIRY_PRESET_SELECT
        );
        assert_eq!(
            modal["blocks"][4]["accessory"]["initial_option"]["value"],
            "7d"
        );
        assert_eq!(
            modal["blocks"][4]["accessory"]["options"]
                .as_array()
                .unwrap()
                .len(),
            5
        );
        assert_eq!(modal["blocks"][5]["type"], "divider");
        assert_eq!(modal["blocks"][6]["type"], "section");
        assert_eq!(modal["blocks"][6]["block_id"], PERSONAL_SETTINGS_BLOCK_ID);
        assert!(modal["blocks"][6]["text"]["text"]
            .as_str()
            .unwrap()
            .contains("7d · Slack · Open modal"));
        assert_eq!(
            modal["blocks"][6]["accessory"]["action_id"],
            ACTION_OPEN_PREFERENCES
        );
        assert_eq!(
            modal["blocks"][6]["accessory"]["text"]["text"],
            "⚙️ Settings"
        );
        let meta: ModalMetadata =
            serde_json::from_str(modal["private_metadata"].as_str().unwrap()).unwrap();
        assert_eq!(meta.response_url, "https://hooks.slack.com/commands/1");
        assert_eq!(meta.expiry_rev, 0);
        assert_eq!(meta.delivery_rev, 0);

        let notice = UpgradeNotice {
            summary: "Missing permissions: `chat:write`".to_string(),
            upgrade_url: "https://example.workers.dev/upgrade?t=abc".to_string(),
        };
        let updated = build_create_secret_modal(
            "https://hooks.slack.com/commands/1",
            1_799_000_000,
            None,
            Some("4h"),
            DELIVERY_WEB_NOTIFY,
            "4h · Web link (DM) · Instant send",
            Some(&notice),
            2,
            3,
        );
        assert!(updated["blocks"][0]["element"]
            .get("initial_value")
            .is_none());
        assert_eq!(updated["blocks"][2]["block_id"], "delivery_mode_block_3");
        assert_eq!(
            updated["blocks"][2]["element"]["initial_option"]["value"],
            DELIVERY_WEB_NOTIFY
        );
        assert_eq!(updated["blocks"][3]["block_id"], "expiry_datetime_block_2");
        assert_eq!(updated["blocks"][4]["block_id"], "expiry_presets_block_2");
        assert_eq!(
            updated["blocks"][4]["accessory"]["initial_option"]["value"],
            "4h"
        );
        assert_eq!(updated["blocks"][7]["block_id"], UPGRADE_NOTICE_BLOCK_ID);
        assert_eq!(
            updated["blocks"][7]["accessory"]["url"],
            "https://example.workers.dev/upgrade?t=abc"
        );
    }

    #[test]
    fn preferences_modal_and_app_home_view_render_safely() {
        let prefs = UserPreferences {
            always_open_modal: false,
            default_expiry_preset: "14d".to_string(),
            default_delivery: DELIVERY_WEB_SILENT.to_string(),
        };
        let meta = PreferencesModalMetadata {
            parent_view_id: "V123".to_string(),
            parent_response_url: "https://hooks.slack.com/commands/1".to_string(),
            parent_expiry_rev: 1,
            parent_delivery_rev: 2,
        };
        let notice = UpgradeNotice {
            summary: "App Home disabled".to_string(),
            upgrade_url: "https://example.workers.dev/upgrade?t=xyz".to_string(),
        };
        let modal = build_preferences_modal(&prefs, &meta, Some(&notice), false);
        assert_eq!(modal["callback_id"], PREFERENCES_MODAL_CALLBACK_ID);
        assert!(modal["title"]["text"].as_str().unwrap().chars().count() <= 24);
        assert_eq!(
            modal["blocks"][0]["element"]["initial_option"]["value"],
            INLINE_MODE_INSTANT
        );
        assert_eq!(
            modal["blocks"][1]["element"]["initial_option"]["value"],
            "14d"
        );
        assert_eq!(
            modal["blocks"][2]["element"]["initial_option"]["value"],
            DELIVERY_WEB_SILENT
        );
        assert_eq!(modal["blocks"][3]["type"], "divider");
        assert_eq!(modal["blocks"][4]["block_id"], UPGRADE_NOTICE_BLOCK_ID);
        assert!(serde_json::to_string(&modal)
            .unwrap()
            .contains(PROJECT_SITE_URL));

        let admin_modal = build_preferences_modal(&prefs, &meta, Some(&notice), true);
        let admin_blocks = admin_modal["blocks"].as_array().unwrap();
        assert_eq!(
            admin_blocks[5]["elements"][0]["action_id"],
            ACTION_OPEN_API_TOKENS_MODAL
        );
        assert_eq!(
            admin_blocks[5]["elements"][1]["action_id"],
            ACTION_OPEN_API_DOCS_MODAL
        );
        assert_eq!(admin_blocks[7]["block_id"], UPGRADE_NOTICE_BLOCK_ID);
        assert!(serde_json::to_string(&admin_modal)
            .unwrap()
            .contains(PROJECT_SITE_URL));

        let links = vec![ActiveWebSecretSummary {
            id_hash: "a".repeat(64),
            label: Some("Prod <!here> *key*".to_string()),
            expires_at: 1_800_000_000,
            notify_on_open: true,
        }];
        let non_admin_home = build_app_home_view(
            &prefs,
            &links,
            None,
            None,
            "/secret",
            Some("Saved!"),
            Some(&notice),
            "0.2.0",
        );
        assert_eq!(non_admin_home["type"], "home");
        let blocks = non_admin_home["blocks"].as_array().unwrap();
        assert_eq!(blocks[0]["text"]["text"], "Secret Message");
        assert_eq!(blocks[2]["block_id"], UPGRADE_NOTICE_BLOCK_ID);
        let serialized = serde_json::to_string(&blocks).unwrap();
        assert!(serialized.contains("Send one-time, self-destructing secrets"));
        assert!(serialized.contains("*Personal defaults*"));
        assert!(serialized.contains("*External API tokens*"));
        assert!(serialized.contains("Ask a workspace admin"));
        assert!(serialized.contains(PROJECT_SITE_URL));
        assert!(!serialized.contains("<!here>"));
        assert!(serialized.contains("&lt;!here&gt;"));
        assert!(serialized.contains("∗key∗"));
        assert!(serialized.contains(ACTION_HOME_REVOKE_WEB_SECRET));
        assert!(serialized.contains(ACTION_HOME_PREF_INLINE_MODE));
        assert!(serialized.contains(ACTION_HOME_PREF_EXPIRY));
        assert!(serialized.contains(ACTION_HOME_PREF_DELIVERY));
        assert!(!serialized.contains(ACTION_OPEN_CREATE_API_TOKEN_MODAL));
        assert!(!serialized.contains(ACTION_OPEN_API_DOCS_MODAL));
        assert!(!serialized.contains(ACTION_HOME_REVOKE_API_TOKEN));
        assert!(!serialized.contains(ACTION_HOME_RUN_DOCTOR));

        let tokens = vec![ActiveApiTokenSummary {
            token_id: "tok_0123456789abcdef".to_string(),
            name: "CI <!channel> *bot*".to_string(),
            token_prefix: "sm_abcdef12".to_string(),
            created_at: 1_798_000_000,
            last_used_at: Some(1_798_100_000),
            expires_at: Some(1_805_000_000),
            scope_summary: Some("Modes: channel · Targets: C0123ABCD".to_string()),
        }];
        let mut doctor = AppHomeDoctorSummary {
            scopes_granted: 5,
            scopes_required: 5,
            missing_scopes: vec![],
            events_verified: false,
            home_tab_enabled: Some(true),
            token_source: Some("worker_secret"),
            team_pinned: true,
            admin_restricted: true,
            oauth_configured: true,
            manifest_sync_configured: false,
            live_auth_ok: Some(true),
            latest_release: Some("v0.4.0".to_string()),
            update_available: true,
            custom_icon_set: Some(false),
            logo_download_url: "https://example.workers.dev/logo.png?download=1".to_string(),
            display_settings_url: "https://app.slack.com/app-settings/T123/A123/general"
                .to_string(),
            weak_encryption_key: false,
        };
        let admin_home = build_app_home_view(
            &prefs,
            &links,
            Some(AppHomeApiTokens {
                tokens: &tokens,
                api_endpoint: "https://example.workers.dev/api/v1/secrets",
                admin_restricted: true,
            }),
            Some(&doctor),
            "/secret",
            None,
            None,
            "0.3.2",
        );
        let admin_serialized = serde_json::to_string(&admin_home["blocks"]).unwrap();
        assert!(admin_serialized.contains(ACTION_OPEN_CREATE_API_TOKEN_MODAL));
        assert!(admin_serialized.contains(ACTION_OPEN_API_DOCS_MODAL));
        assert!(admin_serialized.contains(ACTION_HOME_REVOKE_API_TOKEN));
        assert!(admin_serialized.contains(PROJECT_SITE_URL));
        assert!(admin_serialized.contains("Restricted to configured workspace admins."));
        assert!(admin_serialized.contains("&lt;!channel&gt;"));
        assert!(admin_serialized.contains("∗bot∗"));
        assert!(!admin_serialized.contains("<!channel>"));
        assert!(admin_serialized.contains("Revoke API token?"));
        assert!(admin_serialized.contains(ACTION_HOME_RUN_DOCTOR));
        assert!(admin_serialized.contains("App health (Doctor)"));
        assert!(admin_serialized.contains("v0.4.0"));
        assert!(admin_serialized.contains("available"));
        assert!(admin_serialized
            .contains("https://github.com/neufeldtech/secretmessage-hosted/releases/tag/v0.4.0"));
        assert!(admin_serialized.contains(ACTION_OPEN_UPGRADE_GUIDE_MODAL));
        assert!(admin_serialized.contains("Secret Message `v0.3.2`"));
        assert!(admin_serialized.contains("auth.test` OK"));
        assert!(admin_serialized.contains("Event Subscriptions → Retry → Save"));
        assert!(admin_serialized.contains("Default Slack robot"));
        assert!(admin_serialized.contains(ACTION_OPEN_LOGO_DOWNLOAD));
        assert!(admin_serialized.contains(ACTION_OPEN_APP_SETTINGS));

        doctor.custom_icon_set = Some(true);
        doctor.weak_encryption_key = true;
        doctor.update_available = false;
        doctor.latest_release = Some("v0.3.2".to_string());
        let custom_icon_home = build_app_home_view(
            &prefs,
            &links,
            Some(AppHomeApiTokens {
                tokens: &tokens,
                api_endpoint: "https://example.workers.dev/api/v1/secrets",
                admin_restricted: true,
            }),
            Some(&doctor),
            "/secret",
            None,
            None,
            "0.3.2",
        );
        let custom_serialized = serde_json::to_string(&custom_icon_home["blocks"]).unwrap();
        assert!(custom_serialized.contains("Custom logo uploaded"));
        assert!(custom_serialized.contains("Shorter than 32 bytes"));
        assert!(custom_serialized.contains(":white_check_mark: up to date"));
        assert!(custom_serialized
            .contains("https://github.com/neufeldtech/secretmessage-hosted/releases/tag/v0.3.2"));
        assert!(!custom_serialized.contains(ACTION_OPEN_UPGRADE_GUIDE_MODAL));
        assert!(!custom_serialized.contains(ACTION_OPEN_LOGO_DOWNLOAD));
        assert!(!custom_serialized.contains(ACTION_OPEN_APP_SETTINGS));
    }

    #[test]
    fn api_token_modals_enforce_slack_constraints_and_escape_names() {
        let endpoint = "https://example.workers.dev/api/v1/secrets";
        let tokens = vec![ActiveApiTokenSummary {
            token_id: "tok_fedcba9876543210".to_string(),
            name: "Ops <!here> *key*".to_string(),
            token_prefix: "sm_12345678".to_string(),
            created_at: 1_798_000_000,
            last_used_at: None,
            expires_at: Some(1_805_000_000),
            scope_summary: Some("Modes: channel · Targets: <!here>".to_string()),
        }];

        let list_modal = build_api_tokens_modal(&tokens, endpoint, false, Some("Updated"));
        assert_eq!(list_modal["callback_id"], API_TOKENS_MODAL_CALLBACK_ID);
        assert!(
            list_modal["title"]["text"]
                .as_str()
                .unwrap()
                .chars()
                .count()
                <= 24
        );
        assert!(list_modal.get("submit").is_some());
        let list_json = serde_json::to_string(&list_modal).unwrap();
        assert!(list_json.contains(API_TOKEN_EXPIRY_BLOCK_ID));
        assert!(list_json.contains(API_TOKEN_MODES_BLOCK_ID));
        assert!(list_json.contains(API_TOKEN_TARGETS_BLOCK_ID));
        assert!(list_json.contains(ACTION_MODAL_REVOKE_API_TOKEN));
        assert!(list_json.contains("Never used"));
        assert!(list_json.contains("Expires <!date^1805000000^"));
        assert!(list_json.contains("Scope: Modes: channel · Targets: &lt;!here&gt;"));
        assert!(list_json.contains("Restricted to Slack workspace admins/owners."));
        assert!(list_json.contains("&lt;!here&gt;"));
        assert!(list_json.contains("∗key∗"));
        assert!(!list_json.contains("<!here>"));
        assert!(list_json.contains("Revoke API token?"));

        let create_modal = build_create_api_token_modal(endpoint);
        assert_eq!(
            create_modal["callback_id"],
            CREATE_API_TOKEN_MODAL_CALLBACK_ID
        );
        assert!(
            create_modal["title"]["text"]
                .as_str()
                .unwrap()
                .chars()
                .count()
                <= 24
        );
        assert!(create_modal.get("submit").is_some());
        assert_eq!(
            create_modal["blocks"][0]["block_id"],
            API_TOKEN_NAME_BLOCK_ID
        );
        assert_eq!(
            create_modal["blocks"][1]["block_id"],
            API_TOKEN_EXPIRY_BLOCK_ID
        );
        assert_eq!(
            create_modal["blocks"][2]["block_id"],
            API_TOKEN_MODES_BLOCK_ID
        );
        assert_eq!(
            create_modal["blocks"][3]["block_id"],
            API_TOKEN_TARGETS_BLOCK_ID
        );

        let created_modal = build_api_token_created_modal(
            "tok_fedcba9876543210",
            "Ops <!here> *key*",
            "sm_raw_example_value",
            endpoint,
            Some(1_805_000_000),
            Some("Modes: channel · Targets: #ops-alerts"),
            Some("channel"),
            Some("#ops-alerts"),
        );
        assert_eq!(
            created_modal["callback_id"],
            API_TOKEN_CREATED_MODAL_CALLBACK_ID
        );
        assert!(
            created_modal["title"]["text"]
                .as_str()
                .unwrap()
                .chars()
                .count()
                <= 24
        );
        assert!(created_modal.get("submit").is_none());
        assert_eq!(created_modal["close"]["text"], "Done");
        assert_eq!(created_modal["blocks"][1]["type"], "section");
        assert_eq!(
            created_modal["blocks"][1]["block_id"],
            API_TOKEN_VALUE_BLOCK_ID
        );
        assert!(created_modal["blocks"][1]["text"]["text"]
            .as_str()
            .unwrap()
            .contains("sm_raw_example_value"));
        assert!(created_modal["blocks"]
            .as_array()
            .unwrap()
            .iter()
            .all(|b| b["type"] != "input"));
        let created_json = serde_json::to_string(&created_modal).unwrap();
        assert!(created_json.contains("&lt;!here&gt;"));
        assert!(created_json.contains("∗key∗"));
        assert!(created_json.contains("$SECRETMESSAGE_TOKEN"));
        assert!(created_json.contains(r##"\"channel\":\"#ops-alerts\""##));

        let link_created = build_api_token_created_modal(
            "tok_link",
            "PagerDuty",
            "sm_link_example",
            endpoint,
            None,
            Some("Modes: link"),
            Some("link"),
            None,
        );
        assert!(serde_json::to_string(&link_created)
            .unwrap()
            .contains(r#"\"link\":true"#));

        let user_created = build_api_token_created_modal(
            "tok_user",
            "Bot",
            "sm_user_example",
            endpoint,
            None,
            Some("Targets: U0123ABCD"),
            None,
            Some("U0123ABCD"),
        );
        assert!(serde_json::to_string(&user_created)
            .unwrap()
            .contains(r#"\"user\":\"U0123ABCD\""#));

        let email_created = build_api_token_created_modal(
            "tok_email",
            "HR",
            "sm_email_example",
            endpoint,
            None,
            Some("Targets: alex@example.com"),
            None,
            Some("alex@example.com"),
        );
        assert!(serde_json::to_string(&email_created)
            .unwrap()
            .contains(r#"\"email\":\"alex@example.com\""#));

        let update = build_modal_view_update_response(created_modal);
        assert_eq!(update["response_action"], "update");
        assert_eq!(
            update["view"]["callback_id"],
            API_TOKEN_CREATED_MODAL_CALLBACK_ID
        );
    }

    #[test]
    fn api_docs_modal_enforces_slack_constraints_and_documents_all_targets() {
        let endpoint = "https://example.workers.dev/api/v1/secrets";
        let modal = build_api_docs_modal(endpoint);
        assert_eq!(modal["callback_id"], API_DOCS_MODAL_CALLBACK_ID);
        assert!(modal["title"]["text"].as_str().unwrap().chars().count() <= 24);
        assert!(modal.get("submit").is_none());
        assert_eq!(modal["close"]["text"], "Close");
        let blocks = modal["blocks"].as_array().unwrap();
        assert!(blocks.len() <= 100);
        for block in blocks {
            assert_ne!(block["type"], "input");
            if block["type"] == "section" {
                let text = block["text"]["text"].as_str().unwrap();
                assert!(
                    text.chars().count() <= 3_000,
                    "section exceeds 3,000 chars: {}",
                    text.chars().count()
                );
            }
        }
        let serialized = serde_json::to_string(&modal).unwrap();
        for needle in [
            "channel",
            "user",
            "email",
            r#"\"link\":true"#,
            r#"\"link\": \"true\""#,
            "10,000",
            "3,000",
            "DELETE",
            PROJECT_SITE_URL,
        ] {
            assert!(
                serialized.contains(needle),
                "expected API docs modal to contain {needle}"
            );
        }
    }

    #[test]
    fn upgrade_guide_modal_enforces_slack_constraints() {
        let modal = build_upgrade_guide_modal("0.3.11", Some("v0.3.12"));
        assert_eq!(modal["callback_id"], UPGRADE_GUIDE_MODAL_CALLBACK_ID);
        assert!(modal["title"]["text"].as_str().unwrap().chars().count() <= 24);
        assert!(modal.get("submit").is_none());
        assert_eq!(modal["close"]["text"], "Close");
        let blocks = modal["blocks"].as_array().unwrap();
        assert!(blocks.len() <= 100);
        for block in blocks {
            assert_ne!(block["type"], "input");
            if block["type"] == "section" {
                let text = block["text"]["text"].as_str().unwrap();
                assert!(
                    text.chars().count() <= 3_000,
                    "section exceeds 3,000 chars: {}",
                    text.chars().count()
                );
            }
        }
        let serialized = serde_json::to_string(&modal).unwrap();
        for needle in [
            "v0.3.11",
            "v0.3.12",
            "https://github.com/neufeldtech/secretmessage-hosted/releases/tag/v0.3.12",
            "skills/upgrade-secretmessage/SKILL.md",
            "./scripts/deploy-prebuilt.sh",
            "releases.atom",
            PROJECT_SITE_URL,
        ] {
            assert!(
                serialized.contains(needle),
                "expected upgrade guide modal to contain {needle}"
            );
        }
    }

    #[test]
    fn web_link_ephemeral_and_notifications_are_well_formed() {
        let msg = build_web_link_ephemeral(
            "https://example.workers.dev/s#abc123",
            Some("Client <@U1> key"),
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            1_800_000_000,
            true,
            false,
            None,
        );
        assert_eq!(msg["response_type"], "ephemeral");
        assert!(msg.get("text").is_none());
        let text = msg["attachments"][0]["blocks"][0]["text"]["text"]
            .as_str()
            .unwrap();
        assert!(text.contains("`https://example.workers.dev/s#abc123`"));
        assert!(text.contains("&lt;@U1&gt;"));
        assert_eq!(
            msg["attachments"][0]["blocks"][2]["elements"][0]["action_id"],
            ACTION_REVOKE_SECRET
        );
        let ctx = msg["attachments"][0]["blocks"][1]["elements"][0]["text"]
            .as_str()
            .unwrap();
        assert!(ctx.contains("DM when opened"));

        let warned = build_web_link_ephemeral(
            "https://example.workers.dev/s#abc123",
            None,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            1_800_000_000,
            true,
            true,
            Some("https://example.workers.dev/upgrade?t=u1"),
        );
        let w_blocks = warned["attachments"][0]["blocks"].as_array().unwrap();
        assert!(w_blocks[2]["elements"][0]["text"]
            .as_str()
            .unwrap()
            .contains("DM-on-open alerts require updated Slack permissions"));
        assert_eq!(
            w_blocks[3]["elements"][2]["action_id"],
            ACTION_OPEN_UPGRADE_URL
        );
        assert_eq!(
            w_blocks[3]["elements"][2]["url"],
            "https://example.workers.dev/upgrade?t=u1"
        );

        let reconnect =
            build_token_reconnect_ephemeral(Some("https://example.workers.dev/upgrade?t=rec"));
        assert_eq!(reconnect["response_type"], "ephemeral");
        assert_eq!(
            reconnect["attachments"][0]["blocks"][1]["elements"][0]["url"],
            "https://example.workers.dev/upgrade?t=rec"
        );

        let revoked = build_revoked_ephemeral(true);
        assert_eq!(revoked["replace_original"], true);
        let notif = build_web_opened_notification("D123", Some("Client <!here>"), 1_800_000_000);
        assert_eq!(notif["channel"], "D123");
        assert!(!notif["text"].as_str().unwrap().contains("<!here>"));
        assert!(notif["text"].as_str().unwrap().contains("&lt;!here&gt;"));
    }

    #[test]
    fn api_chat_message_escapes_mrkdwn_and_includes_label() {
        let msg = build_api_secret_chat_message(
            "C0123ABCD",
            "CI <!channel> *bot*",
            Some("Staging <@U1> key *rot*"),
            "tok_xyz",
            1_800_000_000,
        );
        assert_eq!(msg["channel"], "C0123ABCD");
        assert!(msg.get("text").is_none());
        let header = msg["attachments"][0]["blocks"][0]["text"]["text"]
            .as_str()
            .unwrap();
        assert!(!header.contains("<!channel>"));
        assert!(!header.contains("<@U1>"));
        assert!(header.contains("&lt;!channel&gt;"));
        assert!(header.contains("&lt;@U1&gt;"));
        assert!(header.contains("∗bot∗"));
        assert!(header.contains("∗rot∗"));
        assert_eq!(
            msg["attachments"][0]["blocks"][1]["elements"][0]["action_id"],
            ACTION_READ_SECRET
        );
        assert_eq!(
            msg["attachments"][0]["blocks"][1]["elements"][0]["value"],
            "tok_xyz"
        );
    }

    #[test]
    fn error_ephemeral_avoids_duplicate_top_level_text() {
        let err = build_error_ephemeral(":x: Failed", "Something went wrong.");
        assert_eq!(err["response_type"], "ephemeral");
        assert!(err.get("text").is_none());
        let fallback = err["attachments"][0]["fallback"].as_str().unwrap();
        assert!(fallback.contains(":x: Failed"));
        assert!(fallback.contains("Something went wrong."));
    }

    #[test]
    fn escapes_mrkdwn_formatting_while_preserving_identifiers() {
        assert_eq!(
            escape_slack_mrkdwn("a `code` ~strike~ _ital_ *bold* <!here>"),
            "a ˋcodeˋ ∼strike∼ ˍitalˍ ∗bold∗ &lt;!here&gt;"
        );
        assert_eq!(
            escape_slack_mrkdwn_code("sm_abc_123 tok_0123 #ops_alerts `x`"),
            "sm_abc_123 tok_0123 #ops_alerts ˋxˋ"
        );
        let msg = build_api_secret_chat_message(
            "C0123ABCD",
            "ci_bot `x` ~y~",
            Some("prod_key `z` ~w~"),
            "tok_xyz",
            1_800_000_000,
        );
        let header = msg["attachments"][0]["blocks"][0]["text"]["text"]
            .as_str()
            .unwrap();
        assert!(header.contains("ciˍbot ˋxˋ ∼y∼"));
        assert!(header.contains("prodˍkey ˋzˋ ∼w∼"));
    }
}
