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
  scopes:
    bot:
      - commands
      - chat:write
      - im:write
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
        assert!(yaml.contains("home_tab_enabled: true"));
        assert!(yaml.contains("messages_tab_read_only_enabled: true"));
        assert!(yaml.contains("request_url: https://secret.example.workers.dev/events"));
        assert!(yaml.contains("- app_home_opened"));
        assert!(yaml.contains("request_url: https://secret.example.workers.dev/interactive"));
        assert!(yaml.contains("- commands"));
        assert!(yaml.contains("- chat:write"));
        assert!(yaml.contains("- im:write"));
        assert!(yaml.contains("- users:read.email"));
        assert!(!yaml.contains("redirect_urls"));
        assert!(!yaml.contains("workflow.steps:execute"));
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
