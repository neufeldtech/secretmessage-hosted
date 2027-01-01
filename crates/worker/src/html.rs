use crate::config::ConfigStatus;
use secretmessage_core::{
    build_manifest_deep_link, parse_semver, render_slack_manifest_yaml, slack_app_manifest_url,
    slack_app_oauth_url, slack_app_redirect_url, UpgradeEvaluation, PROJECT_REPO_URL,
    PROJECT_SITE_URL, REQUIRED_BOT_SCOPES,
};

pub struct HomePageModel<'a> {
    pub origin: &'a str,
    pub command: &'a str,
    pub version: &'a str,
    pub status: &'a ConfigStatus,
    pub d1_ok: bool,
    pub evaluation: &'a UpgradeEvaluation,
    pub home_tab_enabled: Option<bool>,
    pub events_verified: bool,
    pub token_source: Option<&'static str>,
    pub team_pinned: bool,
    pub admin_restricted: bool,
    pub oauth_configured: bool,
    pub manifest_sync_configured: bool,
    pub admin_session: bool,
    pub weak_encryption_key: bool,
    pub live_checked: bool,
    pub live_auth_ok: Option<bool>,
    pub latest_release: Option<&'a str>,
    pub update_available: bool,
    pub custom_icon_set: Option<bool>,
}

pub struct UpgradePageModel<'a> {
    pub origin: &'a str,
    pub command: &'a str,
    pub version: &'a str,
    pub team_id: Option<&'a str>,
    pub app_id: Option<&'a str>,
    pub granted_scopes: &'a [String],
    pub evaluation: &'a UpgradeEvaluation,
    pub home_tab_enabled: Option<bool>,
    pub events_verified: bool,
    pub token_source: Option<&'a str>,
    pub token_disconnected: bool,
    pub oauth_configured: bool,
    pub manifest_sync_configured: bool,
    pub admin_session: bool,
    pub csrf_token: Option<&'a str>,
    pub synced_ok: bool,
    pub err_code: Option<&'a str>,
    pub latest_release: Option<&'a str>,
    pub update_available: bool,
}

fn validated_release_tag_url(tag: &str) -> Option<String> {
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

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

const STYLES: &str = r#"
  :root { color-scheme: light dark; --accent: #F38020; --ok: #1a7f37; --warn: #9a6700; --bg: #f6f7f9; --card: #ffffff; --fg: #1f2328; --muted: #59636e; --border: #d0d7de; }
  @media (prefers-color-scheme: dark) { :root { --bg: #0d1117; --card: #161b22; --fg: #e6edf3; --muted: #8b949e; --border: #30363d; --ok: #3fb950; --warn: #d29922; } }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--fg); margin: 0; padding: 2rem 1rem; line-height: 1.5; }
  main { max-width: 760px; margin: 0 auto; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 1.5rem; margin-bottom: 1.25rem; }
  .brand { display: flex; align-items: center; gap: 0.85rem; margin-bottom: 0.5rem; }
  .brand img { width: 44px; height: 44px; border-radius: 10px; flex-shrink: 0; }
  h1 { margin: 0; font-size: 1.6rem; }
  h2 { margin: 0 0 0.75rem; font-size: 1.15rem; }
  .muted { color: var(--muted); }
  .badge { display: inline-block; padding: 0.2rem 0.6rem; border-radius: 999px; font-size: 0.82rem; font-weight: 600; border: 1px solid currentColor; }
  .ok { color: var(--ok); }
  .warn { color: var(--warn); }
  .btn { display: inline-block; background: var(--accent); color: #fff; text-decoration: none; padding: 0.65rem 1.1rem; border-radius: 8px; font-weight: 600; }
  .btn:hover { opacity: 0.92; }
  .btn-secondary { display: inline-block; background: transparent; color: var(--fg); border: 1px solid var(--border); text-decoration: none; padding: 0.6rem 1rem; border-radius: 8px; font-weight: 600; }
  .btn-secondary:hover { border-color: var(--accent); color: var(--accent); }
  .icon-row { display: flex; align-items: center; gap: 0.85rem; margin-top: 0.75rem; }
  pre { background: var(--bg); border: 1px solid var(--border); border-radius: 8px; padding: 0.85rem; overflow-x: auto; font-size: 0.85rem; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.9em; }
  ul { padding-left: 1.25rem; margin: 0.5rem 0; }
  li { margin: 0.3rem 0; }
  a { color: var(--accent); }
"#;

pub fn render_home_page(model: &HomePageModel<'_>) -> String {
    let setup_ok = model.d1_ok && model.status.configured;
    let attention = model.evaluation.needs_upgrade()
        || !model.events_verified
        || model.update_available
        || model.live_auth_ok == Some(false);
    let badge = if !setup_ok {
        r#"<span class="badge warn">Setup needed</span>"#
    } else if model.admin_session && attention {
        r#"<span class="badge warn">Attention needed</span>"#
    } else {
        r#"<span class="badge ok">Ready</span>"#
    };
    let esc_cmd = escape_html(model.command);
    let esc_ver = escape_html(model.version);
    let esc_base = escape_html(model.origin.trim_end_matches('/'));

    let d1_line = if model.d1_ok {
        r#"<li class="ok"><strong>D1 Database (DB):</strong> Connected</li>"#
    } else {
        r#"<li class="warn"><strong>D1 Database (DB):</strong> Unavailable — run D1 migrations</li>"#
    };

    if !model.admin_session {
        let setup_cta = if setup_ok {
            r#"<a class="btn-secondary" href="/setup">Setup Guide</a>"#
        } else {
            r#"<a class="btn" href="/setup">Start Setup Guide &rarr;</a>"#
        };
        let config_line = if model.status.configured {
            r#"<li class="ok"><strong>Configuration:</strong> Configured</li>"#
        } else {
            r#"<li class="warn"><strong>Configuration:</strong> Setup needed</li>"#
        };
        let events_line = if model.events_verified {
            r#"<li class="ok"><strong>App Home &amp; <code>/events</code>:</strong> Verified</li>"#
        } else {
            r#"<li class="warn"><strong>App Home &amp; <code>/events</code>:</strong> Not yet verified</li>"#
        };
        return format!(
            r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <link rel="icon" type="image/svg+xml" href="/logo.svg">
  <link rel="alternate icon" type="image/png" href="/logo.png">
  <title>Secret Message</title>
  <style>{STYLES}</style>
</head>
<body>
  <main>
    <div class="card">
      <div class="brand">
        <img src="/logo.svg" alt="Secret Message logo" width="44" height="44">
        <h1>Secret Message {badge}</h1>
      </div>
      <p class="muted">Self-hosted one-time secret messages for Slack · Cloudflare Workers (Rust + D1) · v{esc_ver}</p>
      <p>Use <code>{esc_cmd}</code> in Slack to open the secret composer (or customize personal defaults via <strong>⚙️ Settings</strong> or the App Home tab).</p>
      <p style="display:flex;flex-wrap:wrap;gap:0.6rem;align-items:center;">
        {setup_cta}
        <a class="btn-secondary" href="/upgrade">App Upgrade Status</a>
        <a href="/health">Health JSON</a>
        <a href="{PROJECT_SITE_URL}" target="_blank" rel="noopener noreferrer">secretmessage.xyz</a>
      </p>
      <p class="muted" style="font-size:0.85rem;margin-bottom:0;">Origin: <code>{esc_base}</code></p>
    </div>

    <div class="card">
      <h2>Readiness</h2>
      <ul>
        {d1_line}
        {config_line}
        {events_line}
      </ul>
      <p class="muted" style="font-size:0.88rem;margin:0.85rem 0 0;">Live checks, workspace hardening details, and 1-tap diagnostics are restricted to workspace admins via Slack <strong>App Home → 🩺 Run Doctor</strong> (or an admin link from <code>{esc_cmd}</code>).</p>
    </div>
  </main>
</body>
</html>"#
        );
    }

    let mut secret_items = String::new();
    for name in [
        "APP_ENCRYPTION_KEY",
        "SLACK_SIGNING_SECRET",
        "SLACK_BOT_TOKEN",
    ] {
        if model.status.missing_secrets.contains(&name) {
            secret_items.push_str(&format!(
                r#"<li class="warn"><strong><code>{name}</code>:</strong> Missing</li>"#
            ));
        } else if name == "SLACK_BOT_TOKEN" && model.token_source == Some("oauth_d1") {
            secret_items.push_str(&format!(
                r#"<li class="ok"><strong><code>{name}</code>:</strong> Connected via OAuth (encrypted in D1)</li>"#
            ));
        } else {
            secret_items.push_str(&format!(
                r#"<li class="ok"><strong><code>{name}</code>:</strong> Configured</li>"#
            ));
        }
    }

    let scopes_line = if !model.evaluation.scopes_known {
        r#"<li class="muted"><strong>Bot scopes:</strong> Not checked yet — run Doctor Check or <code>/secret</code></li>"#.to_string()
    } else if model.evaluation.missing_scopes.is_empty() {
        format!(
            r#"<li class="ok"><strong>Bot scopes:</strong> {}/{} required granted</li>"#,
            REQUIRED_BOT_SCOPES.len(),
            REQUIRED_BOT_SCOPES.len()
        )
    } else {
        let missing = model
            .evaluation
            .missing_scopes
            .iter()
            .map(|s| format!("<code>{}</code>", escape_html(s)))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            r#"<li class="warn"><strong>Bot scopes:</strong> Missing {missing} — <a href="/upgrade">Update app</a></li>"#
        )
    };

    let home_events_line = match (model.events_verified, model.home_tab_enabled) {
        (true, Some(false)) => {
            r#"<li class="warn"><strong>App Home &amp; <code>/events</code>:</strong> <code>/events</code> verified, but App Home tab is disabled — <a href="/upgrade">Update app</a></li>"#
        }
        (true, _) => {
            r#"<li class="ok"><strong>App Home &amp; <code>/events</code>:</strong> Verified</li>"#
        }
        (false, _) if model.status.configured => {
            r#"<li class="warn"><strong>App Home &amp; <code>/events</code>:</strong> Not yet verified — open <strong>Event Subscriptions</strong> in Slack App settings, click <strong>Retry</strong>, and <strong>Save Changes</strong></li>"#
        }
        (false, _) => {
            r#"<li class="muted"><strong>App Home &amp; <code>/events</code>:</strong> Waiting for Slack secrets</li>"#
        }
    };

    let icon_line = match (model.live_checked, model.custom_icon_set) {
        (true, Some(true)) => {
            r#"<li class="ok"><strong>App icon:</strong> Custom logo uploaded</li>"#
        }
        (true, Some(false)) => {
            r#"<li class="warn"><strong>App icon:</strong> Still using Slack's default robot — <a href="/logo.png?download=1">Download Logo PNG</a>, then upload under <strong>Basic Information → Display Information → App Icon &amp; Preview</strong> in <a href="https://api.slack.com/apps" target="_blank" rel="noopener noreferrer">Slack App Settings</a></li>"#
        }
        _ => {
            r#"<li class="muted"><strong>App icon:</strong> Slack manifests can't set an icon automatically — <a href="/logo.png?download=1">Download Logo PNG</a> · run Doctor Check to verify</li>"#
        }
    };
    let key_line = if model.weak_encryption_key {
        r#"<li class="warn"><strong>Encryption key:</strong> Shorter than 32 bytes — rotate to a 32-byte random key (<code>openssl rand -base64 32</code>) using <code>APP_ENCRYPTION_KEY_PREV</code></li>"#
    } else {
        ""
    };

    let team_label = if model.team_pinned {
        r#"<span class="ok">pinned</span>"#
    } else {
        r#"<span class="muted">unset (optional)</span>"#
    };
    let admin_label = if model.admin_restricted {
        r#"<span class="ok">restricted</span>"#
    } else {
        r#"<span class="ok">Slack workspace admins (default)</span>"#
    };
    let upgrade_mode = match (model.oauth_configured, model.manifest_sync_configured) {
        (true, true) => "OAuth reinstall + Manifest Auto-Sync enabled",
        (true, false) => "OAuth reinstall enabled (manual manifest sync)",
        (false, true) => "Manifest Auto-Sync enabled (manual reinstall)",
        (false, false) => "Manual copy-paste upgrades",
    };

    let live_section = if model.live_checked {
        let auth_line = match model.live_auth_ok {
            Some(true) => {
                r#"<li class="ok"><strong>Slack <code>auth.test</code>:</strong> Connected</li>"#
            }
            Some(false) => {
                r#"<li class="warn"><strong>Slack <code>auth.test</code>:</strong> Token invalid or disconnected — <a href="/upgrade">Reconnect</a></li>"#
            }
            None => {
                r#"<li class="muted"><strong>Slack <code>auth.test</code>:</strong> Skipped (bot token not configured)</li>"#
            }
        };
        let release_line = match model.latest_release {
            Some(latest) if model.update_available => {
                let esc_latest = escape_html(latest);
                let link_html = match validated_release_tag_url(latest) {
                    Some(url) => {
                        let esc_url = escape_html(&url);
                        format!(
                            r#"<a href="{esc_url}" target="_blank" rel="noopener noreferrer">View release</a> · "#
                        )
                    }
                    None => String::new(),
                };
                format!(
                    r#"<li class="warn"><strong>Latest release:</strong> Update available: <code>{esc_latest}</code> (running <code>v{esc_ver}</code>) — {link_html}<a href="/upgrade">How to upgrade</a></li>"#
                )
            }
            Some(latest) => {
                let esc_latest = escape_html(latest);
                format!(
                    r#"<li class="ok"><strong>Latest release:</strong> Up to date (<code>{esc_latest}</code>)</li>"#
                )
            }
            None => {
                r#"<li class="muted"><strong>Latest release:</strong> Could not reach GitHub releases</li>"#
                    .to_string()
            }
        };
        format!(
            r#"<p style="margin:0.85rem 0 0.25rem;"><strong>Live Checks</strong></p><ul>{auth_line}{release_line}</ul>"#
        )
    } else {
        let cached_update = if model.admin_session && model.update_available {
            match model.latest_release {
                Some(latest) => {
                    let esc_latest = escape_html(latest);
                    let notes_link = match validated_release_tag_url(latest) {
                        Some(url) => {
                            let esc_url = escape_html(&url);
                            format!(
                                r#"<a href="{esc_url}" target="_blank" rel="noopener noreferrer">Release notes</a> · "#
                            )
                        }
                        None => String::new(),
                    };
                    format!(
                        r#"<p class="warn" style="font-size:0.9rem;margin:0.85rem 0 0;"><strong>Worker update available:</strong> <code>{esc_latest}</code> (running <code>v{esc_ver}</code>) — {notes_link}<a href="/upgrade">How to upgrade</a></p>"#
                    )
                }
                None => String::new(),
            }
        } else {
            String::new()
        };
        format!(
            r#"{cached_update}<p class="muted" style="font-size:0.88rem;margin:0.85rem 0 0;">Click <strong>Run Doctor Check</strong> to test Slack <code>auth.test</code> and check GitHub for newer releases on demand.</p>"#
        )
    };

    let admin_primary_ctas = if setup_ok {
        r#"<a class="btn" href="/?check=1">Run Doctor Check</a> <a class="btn-secondary" href="/setup">Setup Guide</a>"#
    } else {
        r#"<a class="btn" href="/setup">Start Setup Guide &rarr;</a> <a class="btn-secondary" href="/?check=1">Run Doctor Check</a>"#
    };

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <link rel="icon" type="image/svg+xml" href="/logo.svg">
  <link rel="alternate icon" type="image/png" href="/logo.png">
  <title>Secret Message</title>
  <style>{STYLES}</style>
</head>
<body>
  <main>
    <div class="card">
      <div class="brand">
        <img src="/logo.svg" alt="Secret Message logo" width="44" height="44">
        <h1>Secret Message {badge}</h1>
      </div>
      <p class="muted">Self-hosted one-time secret messages for Slack · Cloudflare Workers (Rust + D1) · v{esc_ver}</p>
      <p>Use <code>{esc_cmd}</code> in Slack to open the secret composer (or customize personal defaults via <strong>⚙️ Settings</strong> or the App Home tab).</p>
      <p style="display:flex;flex-wrap:wrap;gap:0.6rem;align-items:center;">
        {admin_primary_ctas}
        <a class="btn-secondary" href="/upgrade">App Upgrade Status</a>
        <a href="/health">Health JSON</a>
        <a href="{PROJECT_SITE_URL}" target="_blank" rel="noopener noreferrer">secretmessage.xyz</a>
      </p>
      <p class="muted" style="font-size:0.85rem;margin-bottom:0;">Origin: <code>{esc_base}</code></p>
    </div>

    <div class="card">
      <h2>Health &amp; Setup Checklist (Doctor)</h2>
      <ul>
        {d1_line}
        {secret_items}
        {scopes_line}
        {home_events_line}
        {icon_line}
        {key_line}
        <li><strong>Workspace hardening:</strong> <code>ALLOWED_TEAM_ID</code> {team_label} · <code>ADMIN_USER_IDS</code> {admin_label}</li>
        <li><strong>Mobile upgrades:</strong> {upgrade_mode}</li>
      </ul>
      {live_section}
    </div>
  </main>
</body>
</html>"#
    )
}

pub fn render_setup_page(
    base_url: &str,
    command: &str,
    status: &ConfigStatus,
    d1_ok: bool,
    events_verified: bool,
    script_nonce: &str,
    version: &str,
) -> String {
    let origin = base_url.trim_end_matches('/');
    let manifest_yaml = render_slack_manifest_yaml(origin, command);
    let deep_link = build_manifest_deep_link(origin, command);

    let esc_yaml = escape_html(&manifest_yaml);
    let esc_link = escape_html(&deep_link);
    let esc_origin = escape_html(origin);
    let esc_cmd = escape_html(command);
    let esc_nonce = escape_html(script_nonce);
    let esc_ver = escape_html(version);

    let overall_badge = if d1_ok && status.configured && events_verified {
        r#"<span class="badge ok">Setup complete</span>"#
    } else {
        r#"<span class="badge warn">4 quick steps</span>"#
    };
    let step2_badge = if status.configured {
        r#" <span class="badge ok">Done</span>"#
    } else {
        ""
    };
    let step3_badge = if events_verified {
        r#" <span class="badge ok">Done</span>"#
    } else {
        ""
    };

    let d1_line = if d1_ok {
        r#"<li class="ok"><strong>D1 Database (DB):</strong> Connected</li>"#
    } else {
        r#"<li class="warn"><strong>D1 Database (DB):</strong> Unavailable — run migrations (<code>npx wrangler d1 migrations apply DB --remote</code>)</li>"#
    };

    let mut secret_lines = String::new();
    for name in [
        "APP_ENCRYPTION_KEY",
        "SLACK_SIGNING_SECRET",
        "SLACK_BOT_TOKEN",
    ] {
        let missing = status.missing_secrets.contains(&name);
        if missing {
            secret_lines.push_str(&format!(
                r#"<li class="warn"><strong><code>{name}</code>:</strong> Missing</li>"#
            ));
        } else {
            secret_lines.push_str(&format!(
                r#"<li class="ok"><strong><code>{name}</code>:</strong> Configured</li>"#
            ));
        }
    }

    let events_line = if events_verified {
        r#"<li class="ok"><strong>Event Subscriptions (<code>/events</code>):</strong> Verified</li>"#
    } else if status.configured {
        r#"<li class="warn"><strong>Event Subscriptions (<code>/events</code>):</strong> Not yet verified &mdash; complete Step 3 below</li>"#
    } else {
        r#"<li class="muted"><strong>Event Subscriptions (<code>/events</code>):</strong> Waiting for Slack secrets (Step 2)</li>"#
    };

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <link rel="icon" type="image/svg+xml" href="/logo.svg">
  <link rel="alternate icon" type="image/png" href="/logo.png">
  <title>Secret Message Setup</title>
  <style>
    {STYLES}
    button.btn-secondary {{ cursor: pointer; font: inherit; font-weight: 600; }}
    .actions {{ display: flex; flex-wrap: wrap; gap: 0.6rem; align-items: center; margin-top: 0.6rem; }}
    .copy-row {{ display: flex; flex-wrap: wrap; gap: 0.6rem; align-items: center; margin-top: 0.5rem; }}
    details.opt {{ margin-top: 0.85rem; padding-top: 0.65rem; border-top: 1px solid var(--border); }}
    details.opt summary {{ cursor: pointer; font-weight: 600; }}
  </style>
</head>
<body>
  <main>
    <div class="card">
      <div class="brand">
        <img src="/logo.svg" alt="Secret Message logo" width="44" height="44">
        <h1>Secret Message Setup {overall_badge}</h1>
      </div>
      <p class="muted">Single-workspace Cloudflare Workers install (v{esc_ver}). This page is read-only and never accepts secrets over HTTP.</p>
      <ul>
        {d1_line}
        {secret_lines}
        {events_line}
      </ul>
      <div class="actions">
        <a class="btn-secondary" href="/setup">Refresh status</a>
        <a href="/">Back to status</a>
        <a href="{PROJECT_SITE_URL}" target="_blank" rel="noopener noreferrer">secretmessage.xyz</a>
      </div>
    </div>

    <div class="card">
      <h2>1. Create Your Slack App</h2>
      <p>Click below to open Slack with a pre-filled single-workspace manifest pointing at <code>{esc_origin}</code> (<code>/slash</code>, <code>/interactive</code>, and <code>/events</code> for App Home) and slash command <code>{esc_cmd}</code> (includes <code>commands</code> plus REST API delivery scopes <code>chat:write</code>, <code>im:write</code>, <code>users:read</code>, and <code>users:read.email</code>).</p>
      <p><a class="btn" href="{esc_link}" target="_blank" rel="noopener noreferrer">Create Slack App from Manifest</a></p>
      <p class="muted">After creating the app, click <strong>Install to Workspace</strong> → <strong>Allow</strong>.</p>
      <div class="icon-row">
        <a class="btn-secondary" href="/logo.png?download=1" download="secretmessage-icon.png">Download Slack App Icon (PNG)</a>
        <span class="muted" style="font-size:0.85rem;">Slack manifests can't set an icon URL automatically — upload this PNG under <strong>Basic Information → Display Information → App Icon &amp; Preview</strong> (background color <code>#5E3EA8</code> is already set).</span>
      </div>
      <details style="margin-top:0.85rem;">
        <summary>Show raw manifest YAML</summary>
        <div class="copy-row">
          <button type="button" class="btn-secondary copy-btn" data-copy-target="setup-manifest-yaml">Copy Manifest YAML</button>
        </div>
        <pre><code id="setup-manifest-yaml">{esc_yaml}</code></pre>
      </details>
    </div>

    <div class="card">
      <h2>2. Set the 3 Required Worker Secrets{step2_badge}</h2>
      <p>Run these commands locally from your terminal (or let your AI agent run them):</p>
      <pre><code id="setup-secrets-cmd"># Generate a strong random pepper key (32 bytes base64)
openssl rand -base64 32 | npx wrangler secret put APP_ENCRYPTION_KEY

# From Slack App &gt; Basic Information &gt; App Credentials &gt; Signing Secret
npx wrangler secret put SLACK_SIGNING_SECRET

# From Slack App &gt; OAuth &amp; Permissions &gt; Bot User OAuth Token (xoxb-...)
npx wrangler secret put SLACK_BOT_TOKEN</code></pre>
      <div class="copy-row">
        <button type="button" class="btn-secondary copy-btn" data-copy-target="setup-secrets-cmd">Copy Commands</button>
      </div>
      <p class="muted" style="font-size:0.85rem;margin-bottom:0;">Using a local/prebuilt install from <code>./scripts/setup-config.sh</code>? Append <code>-c wrangler.local.jsonc</code> to each <code>wrangler secret put</code> command.</p>
    </div>

    <div class="card">
      <h2>3. Verify Event Subscriptions (for App Home){step3_badge}</h2>
      <p>Because Slack tests <code>{esc_origin}/events</code> during app creation (before <code>SLACK_SIGNING_SECRET</code> is set), open <strong>Event Subscriptions</strong> in your Slack App settings, click <strong>Retry</strong>, and click <strong>Save Changes</strong> so App Home events start delivering.</p>
    </div>

    <div class="card">
      <h2>4. Verify Installation</h2>
      <pre><code id="setup-doctor-cmd">./scripts/doctor.sh {esc_origin}</code></pre>
      <div class="copy-row">
        <button type="button" class="btn-secondary copy-btn" data-copy-target="setup-doctor-cmd">Copy Doctor Command</button>
      </div>
      <p class="muted" style="margin-bottom:0;">You can also click <strong>Run Doctor Check</strong> on <a href="/">the status page</a> (or inside Slack <strong>App Home</strong>). Once all checks pass, optionally set <code>ALLOWED_TEAM_ID</code>, <code>ADMIN_USER_IDS</code>, and <code>PUBLIC_ORIGIN</code> under <code>vars</code> in your Wrangler config.</p>
    </div>

    <div class="card" style="border-color:var(--ok);">
      <h2 class="ok">You're ready — try it in Slack!</h2>
      <p style="margin-bottom:0;">Type <code>{esc_cmd}</code> in any Slack channel or DM to send your first burn-on-read secret, or open the app's <strong>App Home</strong> tab to set personal defaults and review active external links.</p>
    </div>

    <div class="card">
      <h2>Optional next steps</h2>
      <p class="muted" style="margin-bottom:0.25rem;">Expand below only if you want CI/CD API delivery or phone-only Slack app upgrades.</p>

      <details class="opt">
        <summary>Per-Vendor REST API Tokens (CI/CD &amp; automations)</summary>
        <p style="margin-top:0.65rem;">Manage separate revocable bearer tokens stored strictly as SHA-256 hashes in D1 directly in Slack (<strong>App Home</strong> or <code>{esc_cmd}</code> → <strong>⚙️ Settings</strong> → <strong>Manage Tokens</strong>) or via CLI:</p>
        <pre><code>./scripts/api-token.sh create --name "GitHub Actions" --expires-in-days 90 --modes channel --targets C0123ABCD
./scripts/api-token.sh list
./scripts/api-token.sh revoke "GitHub Actions"

curl -X POST {esc_origin}/api/v1/secrets \
  -H "Authorization: Bearer sm_..." \
  -H "Content-Type: application/json" \
  -d '{{"secret":"temp-password","label":"Staging DB","channel":"C0123ABCD"}}'</code></pre>
        <p class="muted">Send to a Slack channel (<code>channel</code> — ID recommended; lowercase names like <code>#ops-alerts</code> also accepted), user DM (<code>user</code>), email (<code>email</code>), or return a bot-safe external one-time URL (<code>"link": true</code>). Call <code>DELETE /api/v1/secrets/&lt;id_hash&gt;</code> with the same token to revoke an unopened secret.</p>
      </details>

      <details class="opt">
        <summary>Phone-Only Upgrades &amp; Reinstalls (OAuth + Manifest Auto-Sync)</summary>
        <p class="muted" style="margin-top:0.65rem;">Enable 1-tap Slack permission updates and reinstalls from your phone without CLI access by adding optional bindings:</p>
        <pre><code># Under vars (non-secret):
#   SLACK_CLIENT_ID        (Basic Information &gt; App Credentials)
#   ADMIN_USER_IDS         (optional comma-separated Slack user IDs)
#
# As Worker secrets:
npx wrangler secret put SLACK_CLIENT_SECRET
# Optional for 1-tap Manifest API auto-sync (xoxe-1-... refresh token):
npx wrangler secret put SLACK_CONFIG_REFRESH_TOKEN</code></pre>
        <p class="muted" style="margin-bottom:0;">OAuth bot tokens and rotated config refresh tokens are stored in D1 encrypted with domain-separated AES-256-GCM (<code>t1:...</code>) using <code>APP_ENCRYPTION_KEY</code>.</p>
      </details>

      <p style="margin:1rem 0 0;"><a href="/upgrade">App Upgrade Status</a> · <a href="/">Back to status</a> · <a href="/health">Health JSON</a></p>
    </div>
  </main>
  <script nonce="{esc_nonce}">
  (() => {{
    for (const btn of document.querySelectorAll(".copy-btn")) {{
      const origLabel = btn.textContent || "Copy";
      btn.addEventListener("click", async () => {{
        const targetId = btn.getAttribute("data-copy-target");
        const el = targetId ? document.getElementById(targetId) : null;
        if (!el) return;
        const text = el.textContent || "";
        let ok = false;
        try {{
          await navigator.clipboard.writeText(text);
          ok = true;
        }} catch (_e) {{
          const ta = document.createElement("textarea");
          ta.value = text;
          ta.style.position = "fixed";
          ta.style.opacity = "0";
          document.body.appendChild(ta);
          ta.select();
          try {{ ok = document.execCommand("copy"); }} catch (_err) {{ ok = false; }}
          document.body.removeChild(ta);
        }}
        btn.textContent = ok ? "Copied!" : "Copy failed — select manually";
        setTimeout(() => {{ btn.textContent = origLabel; }}, 1800);
      }});
    }}
  }})();
  </script>
</body>
</html>"#
    )
}

pub fn render_web_reveal_page(script_nonce: &str, version: &str) -> String {
    let esc_nonce = escape_html(script_nonce);
    let esc_ver = escape_html(version);
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <meta name="robots" content="noindex,nofollow">
  <link rel="icon" type="image/svg+xml" href="/logo.svg">
  <link rel="alternate icon" type="image/png" href="/logo.png">
  <title>Secret Message</title>
  <style>
    {STYLES}
    button.btn {{ border: 0; cursor: pointer; font: inherit; font-weight: 600; }}
    button.btn:disabled {{ opacity: 0.6; cursor: not-allowed; }}
    button.btn-secondary {{ cursor: pointer; font: inherit; font-weight: 600; }}
    .secret-box {{ white-space: pre-wrap; word-break: break-word; max-height: 60vh; overflow-y: auto; }}
    .actions {{ display: flex; flex-wrap: wrap; gap: 0.6rem; align-items: center; margin-top: 1rem; }}
    .label-box {{ font-weight: 600; margin: 0.5rem 0; }}
    .hidden {{ display: none; }}
  </style>
</head>
<body>
  <main>
    <div class="card">
      <div class="brand">
        <img src="/logo.svg" alt="Secret Message logo" width="44" height="44">
        <h1>Secret Message</h1>
      </div>
      <p id="status" class="muted">Checking link status…</p>
      <p id="label" class="label-box hidden"></p>
      <p id="expiry" class="muted hidden" style="font-size:0.9rem;"></p>

      <div id="reveal-controls" class="actions hidden">
        <button id="reveal-btn" class="btn" type="button">Reveal Secret</button>
      </div>

      <div id="secret-container" class="hidden">
        <pre id="secret-value" class="secret-box"></pre>
        <div class="actions">
          <button id="copy-btn" class="btn-secondary" type="button">Copy Secret</button>
          <span id="copy-status" class="muted" style="font-size:0.85rem;"></span>
        </div>
        <p class="muted" style="font-size:0.85rem;margin-top:0.9rem;">Permanently deleted from storage — closing or refreshing this tab will erase it.</p>
      </div>

      <p class="muted" style="font-size:0.8rem;margin-top:1.5rem;">Powered by <a href="{PROJECT_SITE_URL}" target="_blank" rel="noopener noreferrer">Secret Message</a> (self-hosted · v{esc_ver})</p>
    </div>
  </main>
  <script nonce="{esc_nonce}">
  (async () => {{
    const statusEl = document.getElementById("status");
    const labelEl = document.getElementById("label");
    const expiryEl = document.getElementById("expiry");
    const revealControls = document.getElementById("reveal-controls");
    const revealBtn = document.getElementById("reveal-btn");
    const secretContainer = document.getElementById("secret-container");
    const secretValueEl = document.getElementById("secret-value");
    const copyBtn = document.getElementById("copy-btn");
    const copyStatus = document.getElementById("copy-status");

    const showMessage = (msg, cls) => {{
      statusEl.textContent = msg;
      statusEl.className = cls || "muted";
    }};
    const clearFragment = () => {{
      try {{ history.replaceState(null, "", "/s"); }} catch (_e) {{}}
    }};

    const secretId = window.location.hash.replace(/^#/, "").trim();
    if (!/^[A-Za-z0-9_-]{{16,128}}$/.test(secretId)) {{
      clearFragment();
      showMessage("Invalid or incomplete secret link.", "warn");
      return;
    }}

    const enc = new TextEncoder();
    const hashBuf = await crypto.subtle.digest("SHA-256", enc.encode("secretmessage:v1:id:" + secretId));
    const idHash = Array.from(new Uint8Array(hashBuf)).map((b) => b.toString(16).padStart(2, "0")).join("");

    let statusResp;
    try {{
      statusResp = await fetch("/api/s/status/" + idHash, {{ cache: "no-store" }});
    }} catch (_e) {{
      showMessage("Could not reach the server. Please try again.", "warn");
      return;
    }}

    if (!statusResp.ok) {{
      if (statusResp.status === 429) {{
        showMessage("Too many requests. Please wait a moment and reload.", "warn");
        return;
      }}
      clearFragment();
      showMessage("This secret has already been viewed, revoked, or expired.", "warn");
      return;
    }}

    const meta = await statusResp.json();
    showMessage("A one-time secret message is waiting for you. Opening it permanently deletes it.", "ok");
    if (meta.label) {{
      labelEl.textContent = meta.label;
      labelEl.classList.remove("hidden");
    }}
    if (typeof meta.expires_at === "number") {{
      const dt = new Date(meta.expires_at * 1000);
      const formatted = new Intl.DateTimeFormat(undefined, {{
        dateStyle: "medium",
        timeStyle: "short",
      }}).format(dt);
      expiryEl.textContent = "Expires " + formatted;
      expiryEl.classList.remove("hidden");
    }}
    revealControls.classList.remove("hidden");

    revealBtn.addEventListener("click", async () => {{
      revealBtn.disabled = true;
      revealBtn.textContent = "Revealing…";
      clearFragment();
      let resp;
      try {{
        resp = await fetch("/api/s/reveal", {{
          method: "POST",
          cache: "no-store",
          headers: {{ "Content-Type": "application/json" }},
          body: JSON.stringify({{ secret_id: secretId }}),
        }});
      }} catch (_e) {{
        revealBtn.disabled = false;
        revealBtn.textContent = "Reveal Secret";
        showMessage("Network error while revealing secret. Please try again.", "warn");
        return;
      }}

      revealControls.classList.add("hidden");

      if (!resp.ok) {{
        showMessage("This secret has already been viewed, revoked, or expired.", "warn");
        return;
      }}

      const data = await resp.json();
      showMessage("Secret revealed (permanently deleted from storage).", "ok");
      if (data.label && labelEl.classList.contains("hidden")) {{
        labelEl.textContent = data.label;
        labelEl.classList.remove("hidden");
      }}
      secretValueEl.textContent = data.secret || "";
      secretContainer.classList.remove("hidden");
    }});

    copyBtn.addEventListener("click", async () => {{
      try {{
        await navigator.clipboard.writeText(secretValueEl.textContent || "");
        copyStatus.textContent = "Copied!";
      }} catch (_e) {{
        copyStatus.textContent = "Select and copy manually.";
      }}
    }});
  }})();
  </script>
</body>
</html>"#
    )
}

fn map_upgrade_error(code: &str) -> &'static str {
    match code {
        "invalid_link" => "That upgrade link is invalid or expired. Open /secret in Slack and tap Update App for a fresh link.",
        "missing_app_id" => "App ID has not been detected yet. Run /secret once in Slack, then refresh this page.",
        "sync_not_configured" => "Manifest Auto-Sync is not configured (SLACK_CONFIG_REFRESH_TOKEN missing). Use copy-paste below.",
        "rotate_failed" => "Could not rotate the Slack App Configuration token. Check SLACK_CONFIG_REFRESH_TOKEN or use copy-paste below.",
        "rotate_conflict" => "Another manifest sync ran concurrently. Refresh this page and retry if needed.",
        "invalid_manifest" => "Slack rejected the manifest payload. Please copy and paste the YAML below to see Slack's validation message.",
        "manifest_update_failed" => "Slack returned an error updating the app manifest. Use copy-paste below or retry.",
        "db_error" => "Could not access D1 storage. Please retry in a moment.",
        "access_denied" => "Slack authorization was cancelled or denied.",
        _ => "Something went wrong while updating the Slack app. Please retry or use copy-paste below.",
    }
}

pub fn render_upgrade_page(model: &UpgradePageModel<'_>, script_nonce: &str) -> String {
    let origin = model.origin.trim_end_matches('/');
    let manifest_yaml = render_slack_manifest_yaml(origin, model.command);
    let esc_yaml = escape_html(&manifest_yaml);
    let esc_nonce = escape_html(script_nonce);
    let esc_ver = escape_html(model.version);
    let esc_manifest_url = if model.admin_session {
        escape_html(&slack_app_manifest_url(model.team_id, model.app_id))
    } else {
        "https://api.slack.com/apps".to_string()
    };
    let esc_oauth_url = if model.admin_session {
        escape_html(&slack_app_oauth_url(model.team_id, model.app_id))
    } else {
        "https://api.slack.com/apps".to_string()
    };
    let esc_origin = escape_html(origin);
    let esc_csrf = escape_html(model.csrf_token.unwrap_or_default());

    let overall_badge = if !model.admin_session {
        r#"<span class="badge warn">Sign in from Slack</span>"#
    } else if model.token_disconnected {
        r#"<span class="badge warn">Token disconnected</span>"#
    } else if model.evaluation.needs_upgrade() {
        r#"<span class="badge warn">Update needed</span>"#
    } else if model.update_available {
        r#"<span class="badge warn">Worker update available</span>"#
    } else if model.evaluation.scopes_known {
        r#"<span class="badge ok">Up to date</span>"#
    } else {
        r#"<span class="badge warn">Checking scopes</span>"#
    };

    let worker_update_card = if model.admin_session && model.update_available {
        let esc_latest = escape_html(model.latest_release.unwrap_or("latest"));
        let notes_html = match model.latest_release.and_then(validated_release_tag_url) {
            Some(url) => {
                let esc_url = escape_html(&url);
                format!(
                    r#" (<a href="{esc_url}" target="_blank" rel="noopener noreferrer">release notes</a>)"#
                )
            }
            None => String::new(),
        };
        let target_label = if model.latest_release.is_some() {
            esc_latest.clone()
        } else {
            "the latest release".to_string()
        };
        format!(
            r#"<div class="card" style="border-color:var(--warn);">
      <h2>Worker Software Update Available</h2>
      <p>Running <code>v{esc_ver}</code> → <strong><code>{esc_latest}</code></strong>{notes_html}. Updates take ~15 seconds with zero downtime — your Worker secrets, D1 data, API tokens, and Slack config stay untouched.</p>
      <p style="margin:0.75rem 0 0.25rem;"><strong>Option 1 — AI Agent (easiest)</strong></p>
      <pre><code id="upgrade-agent-prompt">Follow skills/upgrade-secretmessage/SKILL.md to upgrade my secretmessage-hosted Worker to {target_label} and verify with scripts/doctor.sh.</code></pre>
      <div class="actions">
        <button class="btn" type="button" data-copy-target="upgrade-agent-prompt">Copy Agent Prompt</button>
      </div>
      <p style="margin:0.9rem 0 0.25rem;"><strong>Option 2 — Prebuilt CLI (~15s, no Rust needed)</strong></p>
      <pre><code id="upgrade-cli-cmd">./scripts/deploy-prebuilt.sh</code></pre>
      <div class="actions">
        <button class="btn-secondary" type="button" data-copy-target="upgrade-cli-cmd">Copy CLI Command</button>
      </div>
      <p class="muted" style="font-size:0.88rem;margin:0.5rem 0 0;">Using a named config for a second workspace? Pass <code>-c wrangler.local.&lt;slug&gt;.jsonc</code>. Using a GitHub fork? Click <strong>Sync fork</strong> or run <strong>Actions → Deploy Fork</strong> in <code>prebuilt</code> mode (~15s).</p>
      <p class="muted" style="font-size:0.85rem;margin:0.65rem 0 0;">Stay notified: GitHub <strong>Watch → Custom → Releases</strong>, or in Slack run <code>/feed subscribe https://github.com/neufeldtech/secretmessage-hosted/releases.atom</code>.</p>
    </div>"#
        )
    } else {
        String::new()
    };

    let mut banner_html = String::new();
    if model.synced_ok {
        banner_html.push_str(
            r#"<div class="card" style="border-color:var(--ok);"><p class="ok" style="margin:0;"><strong>Manifest synced to Slack!</strong> If new scopes were added, reinstall below so Slack issues a token with the updated permissions.</p></div>"#,
        );
    }
    if let Some(code) = model.err_code {
        let msg = escape_html(map_upgrade_error(code));
        banner_html.push_str(&format!(
            r#"<div class="card" style="border-color:#E01E5A;"><p class="warn" style="margin:0;"><strong>Update notice:</strong> {msg}</p></div>"#
        ));
    }

    let mut scope_items = String::new();
    for scope in REQUIRED_BOT_SCOPES {
        let granted = model.granted_scopes.iter().any(|s| s == scope);
        if model.token_disconnected {
            scope_items.push_str(&format!(
                r#"<li class="warn"><code>{scope}</code> — unknown (token disconnected)</li>"#
            ));
        } else if !model.evaluation.scopes_known {
            scope_items.push_str(&format!(
                r#"<li class="muted"><code>{scope}</code> — not checked yet</li>"#
            ));
        } else if granted {
            scope_items.push_str(&format!(
                r#"<li class="ok"><code>{scope}</code> — granted</li>"#
            ));
        } else {
            scope_items.push_str(&format!(
                r#"<li class="warn"><code>{scope}</code> — missing</li>"#
            ));
        }
    }

    let home_line = match model.home_tab_enabled {
        Some(true) => r#"<li class="ok"><strong>App Home tab:</strong> Enabled</li>"#,
        Some(false) => {
            r#"<li class="warn"><strong>App Home tab:</strong> Disabled in Slack App settings</li>"#
        }
        None => r#"<li class="muted"><strong>App Home tab:</strong> Not checked yet</li>"#,
    };
    let events_line = if model.events_verified {
        r#"<li class="ok"><strong>Event Subscriptions (<code>/events</code>):</strong> Verified</li>"#
    } else {
        r#"<li class="muted"><strong>Event Subscriptions (<code>/events</code>):</strong> Not yet verified</li>"#
    };
    let token_line = match (model.token_disconnected, model.token_source) {
        (true, _) => {
            r#"<li class="warn"><strong>Bot token:</strong> Revoked or invalid — reconnect required</li>"#
        }
        (false, Some("oauth_d1")) => {
            r#"<li class="ok"><strong>Bot token:</strong> OAuth (encrypted in D1)</li>"#
        }
        (false, Some("worker_secret")) => {
            r#"<li class="ok"><strong>Bot token:</strong> Static Worker secret</li>"#
        }
        _ => r#"<li class="warn"><strong>Bot token:</strong> Not configured</li>"#,
    };

    let affected = model.evaluation.affected_features();
    let affected_html = if affected.is_empty() {
        String::new()
    } else {
        let mut lis = String::new();
        for item in affected {
            lis.push_str(&format!("<li>{}</li>", escape_html(item)));
        }
        format!(
            r#"<p class="warn" style="margin-top:0.75rem;margin-bottom:0.25rem;"><strong>Currently limited features:</strong></p><ul>{lis}</ul>"#
        )
    };

    let status_details_html = if model.admin_session {
        format!(
            r#"<ul>
        {token_line}
        {home_line}
        {events_line}
      </ul>
      <p style="margin:0.75rem 0 0.25rem;"><strong>Required Bot Scopes</strong></p>
      <ul>{scope_items}</ul>
      {affected_html}
      <div class="actions" style="margin-top:0.85rem;">
        <a class="btn-secondary" href="/upgrade?refresh=1">Re-check Status</a>
        <a href="/setup">Setup Guide</a> · <a href="/">Status</a>
      </div>"#
        )
    } else {
        r#"<p>Open <strong>Update App</strong> inside Slack (<code>/secret</code> or App Home) as a workspace admin to view live scope diagnostics, workspace deep links, and 1-tap update controls.</p>
      <div class="actions" style="margin-top:0.85rem;">
        <a href="/setup">Setup Guide</a> · <a href="/">Status</a>
      </div>"#
            .to_string()
    };

    let step1_card = if model.admin_session
        && model.manifest_sync_configured
        && model.app_id.is_some()
    {
        let buttons = if model.oauth_configured {
            r#"<button class="btn" type="submit" name="next" value="oauth">Sync Manifest &amp; Reinstall</button>
               <button class="btn-secondary" type="submit" name="next" value="stay">Sync Manifest Only</button>"#
        } else {
            r#"<button class="btn" type="submit" name="next" value="stay">Sync Manifest to Slack</button>"#
        };
        format!(
            r#"<div class="card">
      <h2>1. Sync App Manifest</h2>
      <p>Push the latest permissions, App Home settings, <code>/events</code>, and OAuth redirect URL straight to Slack from your phone.</p>
      <form method="POST" action="/upgrade/sync-manifest" style="display:flex;flex-wrap:wrap;gap:0.6rem;margin:0.75rem 0;">
        <input type="hidden" name="csrf_token" value="{esc_csrf}">
        {buttons}
      </form>"#
        )
    } else {
        let sync_hint = if !model.admin_session {
            r#"<p class="muted" style="font-size:0.88rem;">You can copy the latest manifest YAML below for manual updates, or open this page via <strong>Update App</strong> inside Slack to unlock admin diagnostics and 1-tap controls.</p>"#
        } else if !model.manifest_sync_configured {
            r#"<p class="muted" style="font-size:0.88rem;">Manifest Auto-Sync is optional. Copy the YAML below and paste it once in Slack, then tap Save Changes.</p>"#
        } else {
            r#"<p class="muted" style="font-size:0.88rem;">Run <code>/secret</code> once in Slack so your App ID is detected for 1-tap syncing.</p>"#
        };
        format!(
            r#"<div class="card">
      <h2>1. Update App Manifest</h2>
      {sync_hint}
      <ol style="padding-left:1.25rem;margin:0.5rem 0 0.85rem;">
        <li>Tap <strong>Copy Latest Manifest YAML</strong>.</li>
        <li>Tap <strong>Open App Manifest in Slack</strong>, select all, paste, and tap <strong>Save Changes</strong>.</li>
        <li>Come back here for Step 2 (reinstall).</li>
      </ol>
      <div class="actions">
        <button id="copy-manifest-btn" class="btn" type="button">Copy Latest Manifest YAML</button>
        <a class="btn-secondary" href="{esc_manifest_url}" target="_blank" rel="noopener noreferrer">Open App Manifest in Slack</a>
        <span id="copy-manifest-status" class="muted" style="font-size:0.85rem;"></span>
      </div>
      <details style="margin-top:0.85rem;">
        <summary>Show manifest YAML</summary>
        <pre><code id="manifest-yaml">{esc_yaml}</code></pre>
      </details>
    </div>"#
        )
    };
    let step1_card = if model.admin_session
        && model.manifest_sync_configured
        && model.app_id.is_some()
    {
        format!(
            r#"{step1_card}
      <details>
        <summary>Manual copy-paste fallback</summary>
        <div class="actions" style="margin:0.75rem 0;">
          <button id="copy-manifest-btn" class="btn-secondary" type="button">Copy Latest Manifest YAML</button>
          <a class="btn-secondary" href="{esc_manifest_url}" target="_blank" rel="noopener noreferrer">Open App Manifest in Slack</a>
          <span id="copy-manifest-status" class="muted" style="font-size:0.85rem;"></span>
        </div>
        <pre><code id="manifest-yaml">{esc_yaml}</code></pre>
      </details>
    </div>"#
        )
    } else {
        step1_card
    };

    let step2_card = if model.admin_session && model.oauth_configured {
        format!(
            r#"<div class="card">
      <h2>2. Reinstall to Workspace</h2>
      <p>Approve the updated permissions directly in Slack. Your refreshed bot token is automatically encrypted (AES-256-GCM) and saved in D1 — no CLI or laptop required.</p>
      <p class="muted" style="font-size:0.88rem;">Complete Step 1 first if you haven't synced the latest manifest yet (Slack requires the <code>/oauth/callback</code> redirect URL to be saved before reinstalling).</p>
      <form method="POST" action="/oauth/install" style="margin-top:0.85rem;">
        <input type="hidden" name="csrf_token" value="{esc_csrf}">
        <button class="btn" type="submit">Reinstall to Slack</button>
      </form>
    </div>"#
        )
    } else if model.oauth_configured {
        r#"<div class="card">
      <h2>2. Reinstall to Workspace</h2>
      <p>1-tap phone reinstall is enabled. To protect your workspace, open this page from the <strong>Update App</strong> button inside Slack (<code>/secret</code>) to start the OAuth reinstall flow.</p>
    </div>"#.to_string()
    } else {
        format!(
            r#"<div class="card">
      <h2>2. Reinstall to Workspace</h2>
      <p>Tap below to open Slack's OAuth &amp; Permissions page and reinstall. Note: if Slack rotates your <code>xoxb-</code> bot token, update <code>SLACK_BOT_TOKEN</code> via Wrangler unless you enable phone-only OAuth below.</p>
      <p style="margin-top:0.85rem;"><a class="btn-secondary" href="{esc_oauth_url}" target="_blank" rel="noopener noreferrer">Open OAuth &amp; Permissions</a></p>
      <details style="margin-top:0.85rem;">
        <summary>Enable 1-tap phone reinstalls (one-time setup)</summary>
        <p class="muted" style="font-size:0.88rem;margin:0.5rem 0;">Add <code>{esc_origin}/oauth/callback</code> to Slack Redirect URLs (included in the manifest above), then configure:</p>
        <pre><code># In wrangler.local.jsonc vars:
"SLACK_CLIENT_ID": "&lt;from Basic Information &gt; App Credentials&gt;"
# Optional allowlist:
"ADMIN_USER_IDS": "U0123ABCD"

# As Worker secrets:
npx wrangler secret put SLACK_CLIENT_SECRET
# Optional for 1-tap Manifest API auto-sync (xoxe-1-...):
npx wrangler secret put SLACK_CONFIG_REFRESH_TOKEN</code></pre>
      </details>
    </div>"#
        )
    };

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <meta name="robots" content="noindex,nofollow">
  <link rel="icon" type="image/svg+xml" href="/logo.svg">
  <link rel="alternate icon" type="image/png" href="/logo.png">
  <title>Secret Message Upgrade</title>
  <style>
    {STYLES}
    button.btn, button.btn-secondary {{ cursor: pointer; font: inherit; font-weight: 600; }}
    button.btn {{ border: 0; }}
    .actions {{ display: flex; flex-wrap: wrap; gap: 0.6rem; align-items: center; margin-top: 0.5rem; }}
    @media (max-width: 520px) {{
      body {{ padding: 1rem 0.75rem; }}
      .actions .btn, .actions .btn-secondary, form .btn, form .btn-secondary {{ width: 100%; text-align: center; box-sizing: border-box; }}
    }}
  </style>
</head>
<body>
  <main>
    {banner_html}
    <div class="card">
      <div class="brand">
        <img src="/logo.svg" alt="Secret Message logo" width="44" height="44">
        <h1>App Upgrade {overall_badge}</h1>
      </div>
      <p class="muted"><a href="{PROJECT_SITE_URL}" target="_blank" rel="noopener noreferrer">Self-hosted Secret Message</a> v{esc_ver} · Mobile permission &amp; reinstall helper</p>
      {status_details_html}
    </div>

    {worker_update_card}
    {step1_card}
    {step2_card}
  </main>
  <script nonce="{esc_nonce}">
  (async () => {{
    const hashToken = window.location.hash.replace(/^#/, "").trim();
    if (hashToken) {{
      try {{ history.replaceState(null, "", window.location.pathname + window.location.search); }} catch (_e) {{}}
      try {{
        const resp = await fetch("/upgrade/session", {{
          method: "POST",
          cache: "no-store",
          credentials: "same-origin",
          headers: {{ "Content-Type": "application/json" }},
          body: JSON.stringify({{ token: hashToken }}),
        }});
        if (resp.ok) {{
          window.location.replace("/upgrade");
          return;
        }}
      }} catch (_e) {{}}
      window.location.replace("/upgrade?err=invalid_link");
      return;
    }}
    for (const form of document.querySelectorAll('form[method="POST"]')) {{
      let submitting = false;
      form.addEventListener("submit", (e) => {{
        if (submitting) {{
          e.preventDefault();
          return;
        }}
        submitting = true;
        setTimeout(() => {{
          for (const b of form.querySelectorAll('button[type="submit"]')) {{
            b.disabled = true;
          }}
        }}, 0);
      }});
    }}
    const copyText = async (text) => {{
      try {{
        await navigator.clipboard.writeText(text);
        return true;
      }} catch (_e) {{
        const ta = document.createElement("textarea");
        ta.value = text;
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        let ok = false;
        try {{ ok = document.execCommand("copy"); }} catch (_err) {{ ok = false; }}
        document.body.removeChild(ta);
        return ok;
      }}
    }};
    for (const copyBtn of document.querySelectorAll("button[data-copy-target]")) {{
      copyBtn.addEventListener("click", async () => {{
        const id = copyBtn.getAttribute("data-copy-target");
        const target = id ? document.getElementById(id) : null;
        if (!target) return;
        const ok = await copyText(target.textContent || "");
        const prev = copyBtn.dataset.prevLabel || copyBtn.textContent || "";
        copyBtn.dataset.prevLabel = prev;
        copyBtn.textContent = ok ? "Copied!" : "Copy manually";
        setTimeout(() => {{ copyBtn.textContent = prev; }}, 1800);
      }});
    }}
    const btn = document.getElementById("copy-manifest-btn");
    const yamlEl = document.getElementById("manifest-yaml");
    const statusEl = document.getElementById("copy-manifest-status");
    if (!btn || !yamlEl) return;
    btn.addEventListener("click", async () => {{
      const ok = await copyText(yamlEl.textContent || "");
      if (statusEl) {{
        statusEl.textContent = ok ? "Copied!" : "Expand YAML and copy manually.";
      }}
    }});
  }})();
  </script>
</body>
</html>"#
    )
}

pub fn render_oauth_result_page(
    ok: bool,
    title: &str,
    message: &str,
    granted_scopes: &[String],
    app_id: Option<&str>,
    version: &str,
) -> String {
    let esc_title = escape_html(title);
    let esc_msg = escape_html(message);
    let esc_ver = escape_html(version);
    let badge = if ok {
        r#"<span class="badge ok">Connected</span>"#
    } else {
        r#"<span class="badge warn">Failed</span>"#
    };

    let scopes_html = if granted_scopes.is_empty() {
        String::new()
    } else {
        let mut lis = String::new();
        for s in granted_scopes {
            lis.push_str(&format!(
                r#"<li class="ok"><code>{}</code></li>"#,
                escape_html(s)
            ));
        }
        format!(
            r#"<p style="margin-top:0.85rem;"><strong>Granted scopes:</strong></p><ul>{lis}</ul>"#
        )
    };

    let back_to_slack = match slack_app_redirect_url(app_id) {
        Some(url) => format!(
            r#"<a class="btn" href="{}">Back to Slack</a>"#,
            escape_html(&url)
        ),
        None => String::new(),
    };

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <meta name="robots" content="noindex,nofollow">
  <link rel="icon" type="image/svg+xml" href="/logo.svg">
  <link rel="alternate icon" type="image/png" href="/logo.png">
  <title>{esc_title}</title>
  <style>{STYLES}</style>
</head>
<body>
  <main>
    <div class="card">
      <div class="brand">
        <img src="/logo.svg" alt="Secret Message logo" width="44" height="44">
        <h1>{esc_title} {badge}</h1>
      </div>
      <p>{esc_msg}</p>
      {scopes_html}
      <p style="margin-top:1.1rem;display:flex;flex-wrap:wrap;gap:0.6rem;align-items:center;">
        {back_to_slack}
        <a class="btn-secondary" href="/upgrade">Upgrade Status</a>
      </p>
      <p class="muted" style="font-size:0.8rem;margin-top:1.25rem;"><a href="{PROJECT_SITE_URL}" target="_blank" rel="noopener noreferrer">Self-hosted Secret Message</a> · v{esc_ver}</p>
    </div>
  </main>
</body>
</html>"#
    )
}
