use crate::config::ConfigStatus;
use secretmessage_core::{build_manifest_deep_link, render_slack_manifest_yaml};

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

pub fn render_home_page(
    base_url: &str,
    command: &str,
    status: &ConfigStatus,
    d1_ok: bool,
    version: &str,
) -> String {
    let badge = if d1_ok && status.configured {
        r#"<span class="badge ok">Ready</span>"#
    } else {
        r#"<span class="badge warn">Setup needed</span>"#
    };
    let esc_cmd = escape_html(command);
    let esc_ver = escape_html(version);
    let esc_base = escape_html(base_url.trim_end_matches('/'));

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
      <p>Use <code>{esc_cmd}</code> in Slack to open the secret modal, or <code>{esc_cmd} your secret</code> to send inline.</p>
      <p><a class="btn" href="/setup">Open Setup Guide</a> &nbsp; <a href="/health">Health JSON</a></p>
      <p class="muted" style="font-size:0.85rem;">Origin: <code>{esc_base}</code></p>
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
    version: &str,
) -> String {
    let origin = base_url.trim_end_matches('/');
    let manifest_yaml = render_slack_manifest_yaml(origin, command);
    let deep_link = build_manifest_deep_link(origin, command);

    let esc_yaml = escape_html(&manifest_yaml);
    let esc_link = escape_html(&deep_link);
    let esc_origin = escape_html(origin);
    let esc_cmd = escape_html(command);
    let esc_ver = escape_html(version);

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

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <link rel="icon" type="image/svg+xml" href="/logo.svg">
  <link rel="alternate icon" type="image/png" href="/logo.png">
  <title>Secret Message Setup</title>
  <style>{STYLES}</style>
</head>
<body>
  <main>
    <div class="card">
      <div class="brand">
        <img src="/logo.svg" alt="Secret Message logo" width="44" height="44">
        <h1>Secret Message Setup</h1>
      </div>
      <p class="muted">Single-workspace Cloudflare Workers install (v{esc_ver}). This page is read-only and never accepts secrets over HTTP.</p>
      <ul>
        {d1_line}
        {secret_lines}
      </ul>
    </div>

    <div class="card">
      <h2>1. Create Your Slack App</h2>
      <p>Click below to open Slack with a pre-filled single-workspace manifest pointing at <code>{esc_origin}</code> and slash command <code>{esc_cmd}</code> (includes <code>commands</code> plus REST API delivery scopes <code>chat:write</code>, <code>im:write</code>, and <code>users:read.email</code>).</p>
      <p><a class="btn" href="{esc_link}" target="_blank" rel="noopener noreferrer">Create Slack App from Manifest</a></p>
      <p class="muted">After creating the app, click <strong>Install to Workspace</strong> → <strong>Allow</strong>.</p>
      <div class="icon-row">
        <a class="btn-secondary" href="/logo.png" download="secretmessage-icon.png">Download Slack App Icon (PNG)</a>
        <span class="muted" style="font-size:0.85rem;">Slack manifests can't set an icon URL automatically — upload this PNG under <strong>Basic Information → Display Information → App Icon &amp; Preview</strong> (background color <code>#5E3EA8</code> is already set).</span>
      </div>
      <details>
        <summary>Show raw manifest YAML</summary>
        <pre><code>{esc_yaml}</code></pre>
      </details>
    </div>

    <div class="card">
      <h2>2. Set the 3 Required Worker Secrets</h2>
      <p>Run these commands locally from your terminal (or let your AI agent run them):</p>
      <pre><code># Generate a strong random pepper key (32 bytes base64)
openssl rand -base64 32 | npx wrangler secret put APP_ENCRYPTION_KEY

# From Slack App > Basic Information > App Credentials > Signing Secret
npx wrangler secret put SLACK_SIGNING_SECRET

# From Slack App > OAuth &amp; Permissions > Bot User OAuth Token (xoxb-...)
npx wrangler secret put SLACK_BOT_TOKEN</code></pre>
    </div>

    <div class="card">
      <h2>3. Verify Installation</h2>
      <pre><code>./scripts/doctor.sh {esc_origin}</code></pre>
      <p class="muted">Once all checks pass, optionally set <code>ALLOWED_TEAM_ID</code> under <code>vars</code> in your Wrangler config to reject webhooks from any other Slack workspace.</p>
    </div>

    <div class="card">
      <h2>4. Optional: Per-Vendor REST API Tokens</h2>
      <p>Mint separate revocable bearer tokens stored strictly as SHA-256 hashes in D1 (no raw tokens saved; Slack envelopes display the registered token name):</p>
      <pre><code>./scripts/api-token.sh create --name "GitHub Actions"
./scripts/api-token.sh list
./scripts/api-token.sh revoke "GitHub Actions"

curl -X POST {esc_origin}/api/v1/secrets \
  -H "Authorization: Bearer sm_..." \
  -H "Content-Type: application/json" \
  -d '{{"secret":"temp-password","label":"Staging DB","channel":"C0123ABCD"}}'</code></pre>
      <p class="muted">Send to a Slack channel (<code>channel</code>), user DM (<code>user</code>), or email (<code>email</code>). Call <code>DELETE /api/v1/secrets/&lt;id_hash&gt;</code> with the same token to revoke an unopened secret.</p>
      <p><a href="/">Back to status</a> · <a href="/health">Health JSON</a></p>
    </div>
  </main>
</body>
</html>"#
    )
}
