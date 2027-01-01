use crate::upgrade::REQUIRED_BOT_SCOPES;
use crate::PROJECT_SITE_URL;
use serde_json::{json, Value};
use url::Url;

/// Validates and normalizes an optional `PUBLIC_ORIGIN` Worker var (`https://host[:port]`
/// or `http://localhost|127.0.0.1|[::1][:port]`, with no credentials, path, query, or fragment).
pub fn normalize_public_origin(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parsed = Url::parse(trimmed).ok()?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return None;
    }
    if parsed.path() != "/" && !parsed.path().is_empty() {
        return None;
    }
    let is_local_http = parsed.scheme() == "http"
        && matches!(parsed.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    if parsed.scheme() != "https" && !is_local_http {
        return None;
    }
    let origin = parsed.origin().ascii_serialization();
    if origin == "null" {
        None
    } else {
        Some(origin)
    }
}

/// Normalizes a slash command name to always begin with `/` (defaulting to `/secret`).
pub fn normalize_command(raw: Option<&str>) -> String {
    let trimmed = raw.unwrap_or("").trim();
    if trimmed.is_empty() {
        return "/secret".to_string();
    }
    if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    }
}

/// Renders a single-workspace Slack App Manifest YAML targeting `base_url`.
pub fn render_slack_manifest_yaml(base_url: &str, command: &str) -> String {
    let origin = base_url.trim().trim_end_matches('/');
    let cmd = normalize_command(Some(command));
    format!(
        r##"display_information:
  name: Secret Message
  description: Send one-time self-destructing secret messages in Slack
  background_color: "#5E3EA8"
  long_description: "Send one-time, self-destructing secret messages in any Slack channel or DM using /secret, share bot-safe external one-time web links with people outside Slack, or automate secret delivery via scoped REST API tokens. Learn more at https://secretmessage.xyz"
features:
  app_home:
    home_tab_enabled: true
    messages_tab_enabled: true
    messages_tab_read_only_enabled: true
  bot_user:
    display_name: Secret Message
    always_online: false
  slash_commands:
    - command: {cmd}
      url: {origin}/slash
      description: Send a one-time self-destructing secret message
      usage_hint: "[optional secret text]"
      should_escape: false
oauth_config:
  redirect_urls:
    - {origin}/oauth/callback
  scopes:
    bot:
      - commands
      - chat:write
      - im:write
      - users:read
      - users:read.email
settings:
  event_subscriptions:
    request_url: {origin}/events
    bot_events:
      - app_home_opened
  interactivity:
    is_enabled: true
    request_url: {origin}/interactive
  org_deploy_enabled: false
  socket_mode_enabled: false
  token_rotation_enabled: false
"##
    )
}

/// Renders the single-workspace Slack App Manifest as JSON (for `apps.manifest.update`).
pub fn render_slack_manifest_json(base_url: &str, command: &str) -> Value {
    let origin = base_url.trim().trim_end_matches('/');
    let cmd = normalize_command(Some(command));
    json!({
        "display_information": {
            "name": "Secret Message",
            "description": "Send one-time self-destructing secret messages in Slack",
            "background_color": "#5E3EA8",
            "long_description": format!("Send one-time, self-destructing secret messages in any Slack channel or DM using /secret, share bot-safe external one-time web links with people outside Slack, or automate secret delivery via scoped REST API tokens. Learn more at {PROJECT_SITE_URL}")
        },
        "features": {
            "app_home": {
                "home_tab_enabled": true,
                "messages_tab_enabled": true,
                "messages_tab_read_only_enabled": true
            },
            "bot_user": {
                "display_name": "Secret Message",
                "always_online": false
            },
            "slash_commands": [
                {
                    "command": cmd,
                    "url": format!("{origin}/slash"),
                    "description": "Send a one-time self-destructing secret message",
                    "usage_hint": "[optional secret text]",
                    "should_escape": false
                }
            ]
        },
        "oauth_config": {
            "redirect_urls": [format!("{origin}/oauth/callback")],
            "scopes": {
                "bot": REQUIRED_BOT_SCOPES
            }
        },
        "settings": {
            "event_subscriptions": {
                "request_url": format!("{origin}/events"),
                "bot_events": ["app_home_opened"]
            },
            "interactivity": {
                "is_enabled": true,
                "request_url": format!("{origin}/interactive")
            },
            "org_deploy_enabled": false,
            "socket_mode_enabled": false,
            "token_rotation_enabled": false
        }
    })
}

/// Builds the Slack 1-click "Create App from Manifest" URL with percent-encoded YAML.
pub fn build_manifest_deep_link(base_url: &str, command: &str) -> String {
    let yaml = render_slack_manifest_yaml(base_url, command);
    let encoded = percent_encode_unreserved(&yaml);
    format!("https://api.slack.com/apps?new_app=1&manifest_yaml={encoded}")
}

fn percent_encode_unreserved(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len() * 3 / 2);
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_public_origin_strictly() {
        assert_eq!(
            normalize_public_origin(Some("https://secret.example.com/")).as_deref(),
            Some("https://secret.example.com")
        );
        assert_eq!(
            normalize_public_origin(Some("  https://secret.example.com:8443  ")).as_deref(),
            Some("https://secret.example.com:8443")
        );
        assert_eq!(
            normalize_public_origin(Some("http://localhost:8787")).as_deref(),
            Some("http://localhost:8787")
        );
        assert_eq!(
            normalize_public_origin(Some("http://127.0.0.1:8787")).as_deref(),
            Some("http://127.0.0.1:8787")
        );
        assert_eq!(normalize_public_origin(None), None);
        assert_eq!(normalize_public_origin(Some("   ")), None);
        assert_eq!(normalize_public_origin(Some("http://example.com")), None);
        assert_eq!(
            normalize_public_origin(Some("https://user:pass@example.com")),
            None
        );
        assert_eq!(
            normalize_public_origin(Some("https://example.com/path")),
            None
        );
        assert_eq!(
            normalize_public_origin(Some("https://example.com?a=1")),
            None
        );
        assert_eq!(normalize_public_origin(Some("javascript:alert(1)")), None);
    }

    #[test]
    fn normalizes_command_names() {
        assert_eq!(normalize_command(None), "/secret");
        assert_eq!(normalize_command(Some("  ")), "/secret");
        assert_eq!(normalize_command(Some("whisper")), "/whisper");
        assert_eq!(normalize_command(Some("/burn")), "/burn");
    }

    #[test]
    fn renders_minimal_single_workspace_manifest() {
        let yaml = render_slack_manifest_yaml("https://secret.example.workers.dev/", "/secret");
        assert!(yaml.contains("url: https://secret.example.workers.dev/slash"));
        assert!(yaml.contains("background_color: \"#5E3EA8\""));
        assert!(
            yaml.contains("long_description: \"Send one-time, self-destructing secret messages")
        );
        assert!(yaml.contains(PROJECT_SITE_URL));
        assert!(yaml.contains("home_tab_enabled: true"));
        assert!(yaml.contains("messages_tab_read_only_enabled: true"));
        assert!(yaml.contains("request_url: https://secret.example.workers.dev/events"));
        assert!(yaml.contains("- app_home_opened"));
        assert!(yaml.contains("request_url: https://secret.example.workers.dev/interactive"));
        assert!(yaml.contains("redirect_urls:"));
        assert!(yaml.contains("- https://secret.example.workers.dev/oauth/callback"));
        assert!(yaml.contains("- commands"));
        assert!(yaml.contains("- chat:write"));
        assert!(yaml.contains("- im:write"));
        assert!(yaml.contains("- users:read\n"));
        assert!(yaml.contains("- users:read.email"));
        assert!(!yaml.contains("workflow.steps:execute"));
    }

    #[test]
    fn renders_manifest_json_matching_required_config() {
        let manifest = render_slack_manifest_json("https://secret.example.workers.dev/", "/secret");
        assert_eq!(
            manifest["oauth_config"]["redirect_urls"][0],
            "https://secret.example.workers.dev/oauth/callback"
        );
        let scopes: Vec<&str> = manifest["oauth_config"]["scopes"]["bot"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(scopes, REQUIRED_BOT_SCOPES);
        assert_eq!(manifest["features"]["app_home"]["home_tab_enabled"], true);
        assert_eq!(
            manifest["settings"]["event_subscriptions"]["request_url"],
            "https://secret.example.workers.dev/events"
        );
        assert_eq!(
            manifest["settings"]["interactivity"]["request_url"],
            "https://secret.example.workers.dev/interactive"
        );
        assert_eq!(
            manifest["features"]["slash_commands"][0]["url"],
            "https://secret.example.workers.dev/slash"
        );
        let long_desc = manifest["display_information"]["long_description"]
            .as_str()
            .unwrap();
        assert!((175..=4000).contains(&long_desc.chars().count()));
        assert!(long_desc.contains(PROJECT_SITE_URL));
    }

    #[test]
    fn builds_percent_encoded_deep_link() {
        let link = build_manifest_deep_link("https://secret.example.workers.dev", "/secret");
        assert!(link.starts_with("https://api.slack.com/apps?new_app=1&manifest_yaml="));
        let encoded = link
            .strip_prefix("https://api.slack.com/apps?new_app=1&manifest_yaml=")
            .unwrap();
        assert!(!encoded.contains(' '));
        assert!(!encoded.contains('\n'));
        assert!(!encoded.contains('+'));
        assert!(encoded.contains("%0A"));
    }
}
