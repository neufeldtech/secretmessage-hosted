# <img src="assets/logo.svg" width="32" align="absmiddle" alt="Secret Message logo" /> Secret Message (Self-Hosted)

Send one-time, self-destructing secret messages in Slack — rewritten in **Rust**, running natively on **Cloudflare Workers + D1**, and designed to run comfortably on the **Cloudflare Workers Free plan**.

> **1 Worker → 1 Slack Workspace.** Zero plaintext secrets or API tokens in D1, minimal single-workspace scopes (`commands`, `chat:write`, `im:write`, `users:read`, `users:read.email`), split-key AES-256-GCM encryption with atomic burn-on-read, and an optional phone-first OAuth reinstall & Manifest Auto-Sync flow (when enabled, refreshed bot/config tokens are stored in D1 encrypted with domain-separated AES-256-GCM `t1:...`).

---

## Option 1: Let an AI Agent Set It Up (Fastest — ~99% Automated)

Paste this prompt into Claude Code, Codex, Cursor, Antigravity, or any terminal-capable coding agent:

```text
Clone https://github.com/neufeldtech/secretmessage-hosted and follow AGENTS.md
to deploy my own single-workspace Secret Message Slack app on Cloudflare Workers
using prebuilt WASM (no local Rust needed). Walk me through only the Slack click
steps when my Worker /setup URL is ready, then verify with scripts/doctor.sh.
```

---

## Option 2: 1-Click Deploy to Cloudflare

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/neufeldtech/secretmessage-hosted)

1. Click **Deploy to Cloudflare** — Cloudflare clones the repo to your GitHub account, compiles Rust via Workers Builds, auto-provisions D1, and deploys. *(Note: cold Rust builds take ~4–6 minutes on Workers Builds, well within the 3,000 free build minutes/month.)*
2. Generate and set `APP_ENCRYPTION_KEY`:
   ```bash
   openssl rand -base64 32 | npx wrangler secret put APP_ENCRYPTION_KEY
   ```
3. Visit `https://<your-worker>.workers.dev/setup` and click **Create Slack App from Manifest**. *(Optional: download the bot icon from `https://<your-worker>.workers.dev/logo.png` or `assets/logo.png` and upload it under **Basic Information → Display Information → App Icon & Preview** — Slack manifests can't set an icon URL automatically.)*
4. Install the app to your Slack workspace and set the 2 Slack secrets:
   ```bash
   npx wrangler secret put SLACK_SIGNING_SECRET
   npx wrangler secret put SLACK_BOT_TOKEN
   ```
   Then open **Event Subscriptions** in your Slack App settings, click **Retry**, and click **Save Changes** so App Home events verify against your new `SLACK_SIGNING_SECRET`.
5. Verify everything (or click **Run Doctor Check** on `https://<your-worker>.workers.dev/` or inside Slack **App Home**):
   ```bash
   ./scripts/doctor.sh https://<your-worker>.workers.dev
   ```

---

## Option 3: Fork + Auto-Deploy via GitHub Actions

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
4. Trigger **Deploy Fork** (or push to `main`). GitHub Actions caches Cargo so repeat deploys take ~45 seconds, and updates are a single **Sync fork** click.

---

## Updating Later

| Install method | How to update |
| --- | --- |
| **Prebuilt WASM** | Run `./scripts/deploy-prebuilt.sh` (or `--version vX.Y.Z`) — verifies SHA-256 + GitHub Artifact Attestation (when `gh` is installed; `SKIP_ATTESTATION=1` to bypass) and syncs `migrations/` |
| **GitHub Fork** | Click **Sync fork** on GitHub (auto-deploys if configured) |
| **Deploy Button clone** | Run `./scripts/update-upstream.sh && git push` |

Switching between prebuilt releases and custom source builds at any time keeps the same Worker, D1 database, secrets, and Slack app.

---

## How It Works (Security & Architecture)

- **Split-key + pepper AES-256-GCM:** Each secret generates a fresh 256-bit `secret_id` (URL-safe base64) and 96-bit nonce via Web Crypto.
  - The `secret_id` lives **only** inside Slack's button payload — never in D1.
  - D1 stores only `id_hash = SHA-256("secretmessage:v1:id:" || secret_id)` and `v1:` ciphertext derived via HKDF-SHA256 from `secret_id` + `APP_ENCRYPTION_KEY`.
  - `id_hash` is bound as GCM Additional Authenticated Data (AAD).
- **Atomic burn-on-read:** Reading executes `DELETE FROM secrets WHERE id_hash = ?1 RETURNING ciphertext, expires_at`, preventing double-reads and shrinking D1 usage to 1 query per reveal.
- **Zero-secret logging:** Plaintext, `secret_id`, signing secrets, bot tokens, peppers, and raw webhook payloads are never logged.
- **SSRF, replay & rate-limit protection:** Every Slack request verifies HMAC-SHA256 (`v0=...`) within a ±300s timestamp window (overflow-safe `abs_diff`). Outbound `response_url` posts strictly require `https://hooks.slack.com/` on the default port under `/commands/` or `/actions/`. Built-in Cloudflare Workers Rate Limiting bindings (`PUBLIC_RATE_LIMITER` 30 req/60s, `API_RATE_LIMITER` 60 req/60s) protect public reveal/status/upgrade/OAuth routes and authenticated API endpoints with zero WAF configuration required (even on `*.workers.dev` and the Free plan).
- **Minimal single-workspace scopes & strict pinning:** `commands` for slash/modal flows plus `chat:write`, `im:write`, `users:read`, and `users:read.email` for REST API delivery and link-open DM alerts. No `teams` table and zero Slack tokens in D1 by default (optional single-workspace OAuth v2 & Manifest API auto-sync encrypt operational tokens with domain-separated AES-256-GCM `t1:...` in `app_state`, pinned write-once to `team_id` and `app_id`, with automatic fallback to static Wrangler secrets if a D1 token fails auth/rotation and `./scripts/reset-app-tokens.sh` to clear cached tokens).
- **Fail-closed admin auth, mobile upgrade helper (`/upgrade`) & built-in Doctor (`/` + App Home):** Admin actions (API token management, `/upgrade` diagnostics, live Doctor checks) require either explicit membership in `ADMIN_USER_IDS` or Slack workspace admin/owner status via `users.info` (failing closed if `users:read` is missing or lookup fails). Slack admin links hand off short-lived tokens in the URL `#fragment` (`POST /upgrade/session` → `__Host-sm_upgrade_session` cookie + session-bound HMAC CSRF tokens on `POST /upgrade/sync-manifest` and `POST /oauth/install`). Unauthenticated `GET /health` and `GET /` expose only minimal readiness status. Optionally set `PUBLIC_ORIGIN` (canonical HTTPS origin), `ADMIN_SIGNING_KEY` (separate signing key), and `APP_ENCRYPTION_KEY_PREV` (zero-downtime key rotation decrypt fallback). Passively detects missing bot scopes (via Slack's `x-oauth-scopes` response header), revoked tokens, and disabled App Home tabs, surfacing a non-blocking **Update App** banner inside `/secret`, **Personal Settings**, and App Home. Works immediately with 1-tap **Copy Latest Manifest YAML** + direct links to Slack settings; optionally add `SLACK_CLIENT_ID`, `SLACK_CLIENT_SECRET`, and `SLACK_CONFIG_REFRESH_TOKEN` for 1-tap Manifest API auto-sync and phone-only single-workspace OAuth reinstalls (`/oauth/install` → `/oauth/callback`).
- **Per-vendor REST API (with expiry & scoping):** Manage independently revocable API tokens stored strictly as domain-separated SHA-256 hashes in D1 (`api_tokens`) — either directly in Slack (**App Home** or `/secret` → **⚙️ Settings** → **Manage Tokens**, showing the raw `sm_...` token once in a read-only section modal so Slack never echoes it back) or via the CLI (`./scripts/api-token.sh`). Tokens support optional expiration (`--expires-in-days 1..3650`; Slack UI defaults to 90 days) and least-privilege delivery scoping (`--modes channel,user,email,link` and `--targets C0123ABCD,#ops-alerts,user@example.com`). Delivered Slack envelopes display the token's registered `name` (non-spoofable attribution), and `DELETE /api/v1/secrets/:id_hash` only allows the owning token to revoke an unopened secret.
  ```bash
  ./scripts/api-token.sh create --name "GitHub Actions" --expires-in-days 90 --modes channel --targets C0123ABCD
  ./scripts/api-token.sh list
  ./scripts/api-token.sh revoke "GitHub Actions"

  curl -X POST https://<your-worker>.workers.dev/api/v1/secrets \
    -H "Authorization: Bearer sm_..." \
    -H "Content-Type: application/json" \
    -d '{"secret":"temp-password","label":"Staging DB","channel":"C0123ABCD","expires_in_seconds":3600}'
  ```
  Targets: pass exactly one of `channel` (ID `C...`/`G...` recommended — immutable and reliable for private channels; lowercase names like `#ops-alerts` are also accepted), `user` (`U...`/`W...`), `email`, or `"link": true` (returns a bot-safe external URL `https://<worker>/s#<secret_id>`). Optional `label`, `expires_in_seconds`, or `expires_at` (up to 30 days; default 7 days).
- **External one-time web links (`/s#<secret_id>`):** Choose **External one-time link** in `/secret` (with optional DM alert when opened and an ephemeral **Revoke link** button) or pass `"link": true` to `POST /api/v1/secrets`. The `secret_id` stays in the URL `#fragment` (never sent on `GET /s` or logged), and the page verifies status via SHA-256 `id_hash` before waiting for an explicit **Reveal Secret** click — so link-preview bots and email scanners never burn the secret.
- **Automatic cleanup:** Daily Cron Trigger (`0 3 * * *` UTC) deletes expired rows from D1.
- **Block Kit UI & per-user defaults:** `/secret` opens the Block Kit composer by default (pre-filling any trailing text), with an inline **Quick expiry** dropdown (`4h` / `1d` / `7d` / `14d` / `30d`), local-timezone date/time picker (up to 30 days), optional label, delivery selector (Slack channel or external one-time link), a separated **Personal settings** row (**⚙️ Settings**), and chunked `plain_text` ephemeral reveal (`emoji: false`, preventing accidental `@here` pings or formatting bugs). Each Slack user can configure their inline `/secret <text>` behavior (open pre-filled modal vs. send immediately), default expiry (`4h`, `1d`, `7d`, `14d`, `30d`), and default delivery mode from **⚙️ Settings** inside the modal or the **App Home** tab (which also lists and revokes their active external links; requires enabling **App Home** + **Event Subscriptions** pointing at `/events` with `app_home_opened`). Supports up to 3,000 chars in the Slack modal and up to 10,000 chars for instant sends or the REST API.

---

## Cloudflare Free Plan Fit

| Resource | Free Plan Limit | Typical Small-Team Usage |
| --- | --- | --- |
| Worker requests | 100,000 / day | Tens to hundreds / day |
| CPU time / request | 10 ms | < 1 ms (pure Rust WASM) |
| D1 reads / day | 5,000,000 / day | Hundreds / day |
| D1 writes / day | 100,000 / day | Tens to hundreds / day |
| Cron triggers | 3 / Worker | 1 / Worker (daily sweep) |
| Worker size | 64 MiB uncompressed | ~0.5–1.5 MiB WASM |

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
