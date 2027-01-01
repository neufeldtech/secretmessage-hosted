# <img src="assets/logo.svg" width="32" align="absmiddle" alt="Secret Message logo" /> Secret Message (Self-Hosted)

[![Release](https://img.shields.io/github/v/release/neufeldtech/secretmessage-hosted)](https://github.com/neufeldtech/secretmessage-hosted/releases/latest)
[![CI](https://github.com/neufeldtech/secretmessage-hosted/actions/workflows/ci.yml/badge.svg)](https://github.com/neufeldtech/secretmessage-hosted/actions/workflows/ci.yml)
[![Cloudflare Workers Free Plan](https://img.shields.io/badge/Cloudflare_Workers-Free_Plan-F38020?logo=cloudflare&logoColor=white)](#cloudflare-free-plan-fit)
[![Rust + WASM](https://img.shields.io/badge/Rust-WASM-000000?logo=rust)](#security--architecture)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](#license)

> **Stop leaving passwords, API keys, and recovery codes in Slack history forever.**
> Send one-time, self-destructing secrets in Slack or via bot-safe external web links — self-hosted in Rust on your own **Cloudflare Workers Free plan (`$0/mo`)** with zero plaintext stored in the database.

[Website](https://secretmessage.xyz) · [Screenshots](#see-it-in-action) · [Features](#features) · [Full feature list](FEATURES.md) · [Why Self-Host?](#why-self-host) · [Quick Start](#quick-start) · [First 60 Seconds](#your-first-60-seconds) · [REST API](#rest-api-for-cicd) · [Security](#security--architecture)

---

## See It in Action

### Send & Burn in Slack

<table>
  <tr>
    <td width="48%" valign="top" align="center">
      <img src="assets/screenshots/composer-modal.png" alt="Send a Secret Slack composer modal" />
      <br><sub>Compose via <code>/secret</code> with label, delivery mode &amp; quick expiry</sub>
    </td>
    <td width="52%" valign="top" align="center">
      <img src="assets/screenshots/slack-envelope.png" alt="Burn-on-read Slack channel envelope" />
      <br><sub>Burn-on-read channel envelope — deleted after 1 view</sub>
      <br><br>
      <img src="assets/screenshots/slack-external-link.png" alt="External one-time link ready ephemeral message in Slack" />
      <br><sub>External one-time link ready with DM-on-open &amp; instant revoke</sub>
    </td>
  </tr>
</table>

### Bot-Safe External One-Time Links (`/s`)

<table>
  <tr>
    <td width="50%" valign="top" align="center">
      <img src="assets/screenshots/web-reveal-ready.png" alt="Bot-safe click-to-reveal secret page before opening" />
      <br><sub>Click-to-reveal prevents link unfurlers &amp; email scanners from burning secrets</sub>
    </td>
    <td width="50%" valign="top" align="center">
      <img src="assets/screenshots/web-reveal-opened.png" alt="Revealed one-time secret page after atomic deletion" />
      <br><sub>Revealed once in-browser and atomically erased from D1</sub>
    </td>
  </tr>
</table>

### Slack App Home

<p align="center">
  <img src="assets/screenshots/app-home.png" alt="Slack App Home tab with personal defaults, active external links, scoped API tokens, and Doctor health check" width="820" />
  <br><sub>Personal defaults, active external links, scoped REST API tokens &amp; built-in Doctor health check</sub>
</p>

---

## Features

- **Burn-on-read Slack envelopes:** Type `/secret` in any channel or DM; Slack's composer modal accepts up to **3,000 characters** (Slack's platform limit), while inline instant-send (`/secret <text>` in instant mode), the REST API, and chunked ephemeral reveals (`plain_text`) support up to **10,000 characters**. The envelope and D1 record are atomically deleted after 1 view.
- **Bot-safe external one-time links (`/s`):** Share secrets with contractors, clients, or guests outside Slack — the key stays in the URL `#fragment` (never logged or sent on `GET /s`), requires an explicit **Reveal Secret** click so link unfurlers and email scanners never burn it, and supports **DM-on-open alerts** plus instant revocation.
- **Personal defaults in Slack App Home:** Every teammate configures their own inline `/secret <text>` mode (pre-filled composer vs. instant send), default expiry (`4h` / `1d` / `7d` / `14d` / `30d`), and default delivery mode, and can view or revoke their unopened external links.
- **Per-vendor REST API for CI/CD:** Create independently revocable, expiring, target-scoped Bearer tokens (in Slack or via CLI) so GitHub Actions, PagerDuty, or scripts can deliver burn-on-read secrets to Slack channels, user DMs, emails, or external links.
- **Zero-knowledge split-key encryption:** AES-256-GCM + HKDF-SHA256 using a random `secret_id` that never touches D1 — only its SHA-256 `id_hash` (bound as GCM AAD) and ciphertext are stored, with a daily Cron cleanup sweep.
- **Hardened out of the box:** Built-in Cloudflare Workers rate limiting (`PUBLIC_RATE_LIMITER` & `API_RATE_LIMITER` on Free plan & `*.workers.dev`), fail-closed admin checks (`ADMIN_USER_IDS` or Slack workspace admins), single-workspace pinning, and SLSA build provenance attestations on prebuilt releases.
- **Built-in Doctor & mobile upgrades:** Check live health from `/` or Slack App Home (**🩺 Run Doctor**), with optional 1-tap Manifest Auto-Sync and single-workspace OAuth reinstalls on `/upgrade`.

See [FEATURES.md](FEATURES.md) for the complete current-state capability list.

---

## Why Self-Host?

| | Secret Message (Self-Hosted) | Typical SaaS Secret Tools |
| --- | --- | --- |
| **Monthly cost** | **`$0/mo`** (Cloudflare Workers Free Plan) | Per-seat SaaS subscription |
| **Data custody** | Runs exclusively in your Cloudflare account; zero plaintext in D1 | Third-party vendor servers |
| **Workspace isolation** | **1 Worker → 1 Slack workspace**, minimal scopes | Multi-tenant SaaS bot |
| **CI/CD REST API** | Included with expiring & target-scoped tokens | Often paid/enterprise tier |
| **Auditability** | MIT open source, pure Rust/WASM, SLSA-attested releases | Closed source |

---

## Quick Start

### Which install method fits you?

| Method | Time | Local Rust? | Best for |
| --- | --- | --- | --- |
| **Option 1: AI Agent (Recommended)** | ~2 min | No | Fastest hands-off setup (Claude Code, Codex, Cursor, Antigravity) |
| **Option 2: Prebuilt WASM CLI** | ~2 min | No | Direct terminal deploy with verified SHA-256 + SLSA attestation |
| **Option 3: Fork + GitHub Actions** | ~3 min | No (CI build) | Team forks with 1-click "Sync fork" auto-deploys |

<details>
<summary>Preview the guided <code>/setup</code> page</summary>
<br>
<p align="center">
  <img src="assets/screenshots/setup-page.png" alt="Guided 4-step /setup page with live status checklist and 1-click Copy buttons" width="460" />
</p>
</details>

### Option 1: Let an AI Agent Set It Up (~2 min)

Paste this prompt into Claude Code, Codex, Cursor, Antigravity, or any terminal-capable coding agent:

```text
Clone https://github.com/neufeldtech/secretmessage-hosted and follow AGENTS.md
to deploy my own single-workspace Secret Message Slack app on Cloudflare Workers
using prebuilt WASM (no local Rust needed). Walk me through only the Slack click
steps when my Worker /setup URL is ready, then verify with scripts/doctor.sh.
```

### Option 2: Prebuilt WASM CLI (~2 min, no Rust needed)

```bash
git clone https://github.com/neufeldtech/secretmessage-hosted
cd secretmessage-hosted
npm install
npx wrangler login
./scripts/setup-config.sh
openssl rand -base64 32 | ./node_modules/.bin/wrangler secret put APP_ENCRYPTION_KEY -c wrangler.local.jsonc
./scripts/deploy-prebuilt.sh
```

Then open the printed `<WORKER_URL>/setup` URL in your browser to:
1. Click **Create Slack App from Manifest** and install to your workspace.
2. Copy and run the two Slack secret commands (`SLACK_SIGNING_SECRET`, `SLACK_BOT_TOKEN`, appending `-c wrangler.local.jsonc`).
3. Open **Event Subscriptions** in your Slack App settings, click **Retry**, and **Save Changes**.
4. Run `./scripts/doctor.sh <WORKER_URL>` to confirm everything is green.

### Option 3: Fork + Auto-Deploy via GitHub Actions (~3 min)

1. Fork this repository on GitHub.
2. Add repository secrets under **Settings → Secrets and variables → Actions**:
   - `CLOUDFLARE_API_TOKEN` (Workers Scripts Edit + D1 Edit)
   - `CLOUDFLARE_ACCOUNT_ID`
3. Optionally add repository variables:
   - `WORKER_NAME` (default `secretmessage`)
   - `D1_DATABASE_NAME` (default `secretmessage-db`)
   - `D1_DATABASE_ID` (your D1 UUID; omit only if auto-creating via wrangler)
   - `SLACK_COMMAND` (default `/secret`)
   - `ALLOWED_TEAM_ID` (recommended once installed)
   - `ADMIN_USER_IDS` (optional comma-separated Slack user IDs)
   - `PUBLIC_ORIGIN` (optional canonical HTTPS origin)
   - `SLACK_CLIENT_ID` (optional, for phone-only OAuth reinstalls)
4. Trigger **Deploy Fork** (or push to `main`). GitHub Actions caches Cargo so repeat deploys take ~45 seconds, and updates are a single **Sync fork** click.

### Multiple Slack workspaces in one Cloudflare account

Each deployment is single-workspace by design. To run additional Slack workspaces in the same Cloudflare account without clashing on Worker or D1 names, give each instance its own name and config file (`--db-name` defaults to `<name>-db`):

```bash
./scripts/setup-config.sh --name secretmessage-acme -c wrangler.local.acme.jsonc
openssl rand -base64 32 | ./node_modules/.bin/wrangler secret put APP_ENCRYPTION_KEY -c wrangler.local.acme.jsonc
./scripts/deploy-prebuilt.sh -c wrangler.local.acme.jsonc
# Later management commands also accept -c:
./scripts/api-token.sh list -c wrangler.local.acme.jsonc
./scripts/reset-app-tokens.sh --all -c wrangler.local.acme.jsonc
```

- **Fork + GitHub Actions:** Set distinct `WORKER_NAME` and `D1_DATABASE_NAME` repository variables per fork.
- **Shared rate-limit namespaces:** `ratelimits` `namespace_id` values (`1001` / `1002`) are account-scoped in Cloudflare, so IP-based buckets are shared across installs in the same account (harmless for most teams; change them per config if you want isolated buckets).

---

## Your First 60 Seconds

Once `./scripts/doctor.sh` passes:

1. Type `/secret` in a DM to yourself — send a test secret in Slack and click **Read message** to see atomic burn-on-read in action.
2. Try **External one-time link (DM me when opened)** — open the `/s#...` URL in a private browser tab to verify the click-to-reveal page and DM alert.
3. Open **Secret Message → Home** in the Slack sidebar to set your defaults and tap **🩺 Run Doctor**.
4. *(Optional)* Pin `ALLOWED_TEAM_ID`, `ADMIN_USER_IDS`, and `PUBLIC_ORIGIN` in your Wrangler `vars`, then let your team know `/secret` is live.

---

## REST API for CI/CD

Manage independently revocable bearer tokens stored strictly as domain-separated SHA-256 hashes in D1 (`api_tokens`) — either directly in Slack (**App Home** or `/secret` → **⚙️ Settings** → **Manage Tokens**, showing the raw `sm_...` token once in a read-only section modal so Slack never echoes it back) or via the CLI ([`scripts/api-token.sh`](scripts/api-token.sh)). Admins can also open **📖 API Usage** anytime inside Slack (**App Home** or `/secret` → **⚙️ Settings**) to copy complete examples without creating a new token.

Tokens support optional expiration (`--expires-in-days 1..3650`; Slack UI defaults to 90 days) and least-privilege delivery scoping (`--modes channel,user,email,link` and `--targets C0123ABCD,#ops-alerts,user@example.com`).

```bash
./scripts/api-token.sh create --name "GitHub Actions" --expires-in-days 90 --modes channel --targets C0123ABCD
./scripts/api-token.sh list
./scripts/api-token.sh revoke "GitHub Actions"
```

### Delivery examples (`POST /api/v1/secrets`)

Every request requires `Authorization: Bearer sm_...`, `Content-Type: application/json`, a `secret` (up to **10,000 characters**), and **exactly one** target:

```bash
# 1. Slack channel (ID C.../G... recommended for private channels; lowercase #name also works)
curl -X POST https://<your-worker>.workers.dev/api/v1/secrets \
  -H "Authorization: Bearer sm_..." -H "Content-Type: application/json" \
  -d '{"secret":"temp-password","label":"Staging DB","channel":"C0123ABCD","expires_in_seconds":3600}'

# 2. Slack user DM (U.../W...)
curl -X POST https://<your-worker>.workers.dev/api/v1/secrets \
  -H "Authorization: Bearer sm_..." -H "Content-Type: application/json" \
  -d '{"secret":"temp-password","user":"U0123ABCD"}'

# 3. Slack user by email lookup
curl -X POST https://<your-worker>.workers.dev/api/v1/secrets \
  -H "Authorization: Bearer sm_..." -H "Content-Type: application/json" \
  -d '{"secret":"temp-password","email":"alex@example.com"}'

# 4. Bot-safe external one-time web link (returns url with #fragment key)
curl -X POST https://<your-worker>.workers.dev/api/v1/secrets \
  -H "Authorization: Bearer sm_..." -H "Content-Type: application/json" \
  -d '{"secret":"temp-password","label":"Contractor key","link":true}'
```

- **Responses:** Returns HTTP `201` with `{"ok":true,"id_hash":"...","channel":"...","ts":"...","expires_at":...}` for Slack deliveries, or `{"ok":true,"id_hash":"...","url":"https://<worker>/s#<secret_id>","expires_at":...}` for web links.
- **Optional fields & lenient JSON:** Optional `label` (max 140 chars, never put secret data here), `expires_in_seconds`, or `expires_at` (Unix seconds, up to 30 days; default 7 days). Stringified booleans and integers such as `"link": "true"` and `"expires_in_seconds": "3600"` are also accepted.
- **Attribution & rate limits:** Delivered Slack envelopes always show the token's registered `name` from D1 (non-spoofable). Requests are rate-limited to **60 req / 60s** per IP and per token.
- **Revocation:** Revoke an unopened secret created by the same token with `DELETE`:
  ```bash
  curl -X DELETE https://<your-worker>.workers.dev/api/v1/secrets/<id_hash> \
    -H "Authorization: Bearer sm_..."
  ```

---

## Updating Later

Updates take **~15 seconds with zero downtime** — existing Worker secrets, D1 data, user preferences, API tokens, and your Slack app stay untouched. You only need to open `/upgrade` if a release adds new Slack permissions.

| Install method | How to update |
| --- | --- |
| **AI Agent (easiest)** | Tell your agent: *"Follow `skills/upgrade-secretmessage/SKILL.md` to upgrade my secretmessage-hosted Worker and verify with `scripts/doctor.sh`."* |
| **Prebuilt WASM (~15s)** | Run `./scripts/deploy-prebuilt.sh` (or `--version vX.Y.Z`, `-c wrangler.local.<slug>.jsonc`) — verifies SHA-256 + GitHub Artifact Attestation (when `gh` is installed; `SKIP_ATTESTATION=1` to bypass) and syncs `migrations/` |
| **GitHub Fork** | Click **Sync fork** on GitHub, or run **Actions → Deploy Fork** with `deploy_mode: prebuilt` (or set repo variable `DEPLOY_MODE=prebuilt`) for ~15s deploys |

Switching between prebuilt releases and custom source builds at any time keeps the same Worker, D1 database, secrets, and Slack app.

### Stay notified about new releases

- **Built-in App Home notice:** The daily cron checks GitHub Releases once a day and shows an update notice + **⬆️ How to Upgrade** guide to workspace admins on **App Home** and `/upgrade`.
- **Slack RSS feed:** Subscribe any ops channel with `/feed subscribe https://github.com/neufeldtech/secretmessage-hosted/releases.atom`
- **GitHub Watch:** Click **Watch → Custom → Releases** on this repository for release-only emails.

---

## Security & Architecture

- **Split-key + pepper AES-256-GCM:** Each secret generates a fresh 256-bit `secret_id` (URL-safe base64) and 96-bit nonce via Web Crypto. The `secret_id` lives **only** inside Slack's button payload or URL `#fragment` — never in D1. D1 stores only `id_hash = SHA-256("secretmessage:v1:id:" || secret_id)` (bound as GCM AAD) and `v1:` ciphertext derived via HKDF-SHA256 from `secret_id` + `APP_ENCRYPTION_KEY`. Derived signing/encryption keys and rejected plaintext buffers are zeroized with `zeroize`, and comparisons use `subtle`.
- **Atomic burn-on-read & daily cleanup:** Reading executes `DELETE FROM secrets WHERE id_hash = ?1 AND delivery_mode = ?2 RETURNING ...`, preventing double-reads in 1 D1 query. A daily Cron Trigger (`0 3 * * *` UTC) deletes expired rows.
- **Zero-secret logging:** Plaintext, `secret_id`, raw API tokens, signing secrets, bot tokens, peppers, and raw webhook payloads are never logged.
- **SSRF, replay & rate-limit protection:** Every Slack request verifies HMAC-SHA256 (`v0=...`) within a ±300s timestamp window (overflow-safe `abs_diff`). Outbound `response_url` posts strictly require `https://hooks.slack.com/` on the default port under `/commands/` or `/actions/`. Built-in Cloudflare Workers Rate Limiting bindings (`PUBLIC_RATE_LIMITER` 30 req/60s, `API_RATE_LIMITER` 60 req/60s) protect public reveal/status/upgrade/OAuth routes and authenticated API endpoints with zero WAF configuration required (works on `*.workers.dev` and the Free plan).
- **Fail-closed admin auth & single-workspace pinning:** Admin actions (API token management, `/upgrade` diagnostics, live Doctor checks) require explicit membership in `ADMIN_USER_IDS` or Slack workspace admin/owner status via `users.info` (failing closed if `users:read` is absent or lookup fails). Slack admin links hand off short-lived tokens via URL `#fragment` (`POST /upgrade/session` → `__Host-sm_upgrade_session` cookie + session-bound HMAC CSRF tokens on `POST /upgrade/sync-manifest` and `POST /oauth/install`). Unauthenticated `GET /health` and `GET /` expose only minimal readiness status. Single-workspace OAuth v2 & Manifest Auto-Sync encrypt operational tokens with domain-separated AES-256-GCM (`t1:...`) in `app_state`, pinned write-once to `team_id` and `app_id`, with automatic fallback to static Wrangler secrets on disconnect/rotation error.
- **Optional hardening & operations:** Set `PUBLIC_ORIGIN` (canonical HTTPS origin), `ADMIN_SIGNING_KEY` (separate signing key), and `APP_ENCRYPTION_KEY_PREV` (zero-downtime key rotation decrypt fallback). Use `./scripts/reset-app-tokens.sh` to clear cached D1 OAuth/config tokens at any time.

---

## Cloudflare Free Plan Fit

| Resource | Free Plan Limit | Typical Small-Team Usage |
| --- | --- | --- |
| Worker requests | 100,000 / day | Tens to hundreds / day |
| CPU time / request | 10 ms | < 1 ms (pure Rust WASM) |
| Rate Limiting bindings | Included | 2 bindings (`PUBLIC_RATE_LIMITER`, `API_RATE_LIMITER`) |
| D1 reads / day | 5,000,000 / day | Hundreds / day |
| D1 writes / day | 100,000 / day | Tens to hundreds / day |
| Cron triggers | 3 / Worker | 1 / Worker (daily sweep) |
| Worker size | 64 MiB uncompressed | ~0.4–1.2 MiB WASM (~411 KiB gzip) |

---

## Local Development

```bash
cp .dev.vars.example .dev.vars   # fill in test/dev values (gitignored)
npm install
npm run migrate:local
./scripts/build.sh
npx wrangler dev
```

Run checks:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test
```

## License

MIT — Copyright (c) 2026 Jordan Neufeld.
