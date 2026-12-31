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
      <p>Use <code>{esc_cmd}</code> in Slack to open the secret composer (or customize personal defaults via <strong>⚙️ Defaults</strong> or the App Home tab).</p>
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
      <p>Click below to open Slack with a pre-filled single-workspace manifest pointing at <code>{esc_origin}</code> (<code>/slash</code>, <code>/interactive</code>, and <code>/events</code> for App Home) and slash command <code>{esc_cmd}</code> (includes <code>commands</code> plus REST API delivery scopes <code>chat:write</code>, <code>im:write</code>, and <code>users:read.email</code>).</p>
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
      <p class="muted">Send to a Slack channel (<code>channel</code>), user DM (<code>user</code>), email (<code>email</code>), or return a bot-safe external one-time URL (<code>"link": true</code>). Call <code>DELETE /api/v1/secrets/&lt;id_hash&gt;</code> with the same token to revoke an unopened secret.</p>
      <p><a href="/">Back to status</a> · <a href="/health">Health JSON</a></p>
    </div>
  </main>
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

      <p class="muted" style="font-size:0.8rem;margin-top:1.5rem;">Self-hosted Secret Message · v{esc_ver}</p>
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

    const secretId = window.location.hash.replace(/^#/, "").trim();
    if (!/^[A-Za-z0-9_-]{{16,128}}$/.test(secretId)) {{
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

      try {{ history.replaceState(null, "", "/s"); }} catch (_e) {{}}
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
