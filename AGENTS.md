# AGENTS.md — Setup, Operations & Contribution Guide

This file is the authoritative runbook for coding agents helping a user deploy, configure, verify, update, or modify **secretmessage-hosted**.

## Architecture Summary

- **Runtime:** Cloudflare Workers (Rust compiled to WebAssembly via `worker = "0.10"` and `worker-build = "0.10"`).
- **Storage:** Cloudflare D1 (`DB` binding), four tables (`secrets`, `api_tokens`, `user_preferences`, and `app_state` — `migrations/0001_init.sql` through `migrations/0009_release_check_cache.sql`). Zero raw API tokens or secret plaintexts are stored in D1 (only domain-separated SHA-256 hashes of API tokens, with audit columns `created_by_user_id`/`revoked_by_user_id` plus optional `expires_at`, `allowed_modes`, and `allowed_targets`). By default zero Slack tokens are stored in D1; if optional mobile OAuth v2 / Manifest Auto-Sync is enabled, refreshed bot and config tokens are stored encrypted in `app_state` with domain-separated AES-256-GCM (`t1:...`), with automatic fallback to static Wrangler secrets on disconnect/rotation error.
- **Rate Limiting:** Native Cloudflare Workers Rate Limiting bindings (`ratelimits` in `wrangler*.jsonc`: `PUBLIC_RATE_LIMITER` 30/60s for `/api/s/*`, `/upgrade/*`, `/oauth/*`, `/?check=1`, and unauthenticated `/api/v1/*`; `API_RATE_LIMITER` 60/60s per IP and per `token_id` on `/api/v1/*`).
- **Tenancy & Auth:** **Single-workspace** (1 Worker deployment → 1 Slack workspace), pinned via `ALLOWED_TEAM_ID` and write-once `app_state.team_id`/`app_id`. Admin actions require explicit `ADMIN_USER_IDS` membership or Slack workspace admin/owner status via `users.info` (fail-closed if `users:read` is absent or lookup fails). Optional `PUBLIC_ORIGIN`, `ADMIN_SIGNING_KEY`, and `APP_ENCRYPTION_KEY_PREV` harden origin generation, signing key separation, and key rotation.
- **Cron Trigger:** Daily at `0 3 * * *` UTC — purges expired rows from D1 and caches the latest upstream GitHub Release tag in `app_state` for passive admin update notices.
- **Encryption:** Split-key + server-pepper **AES-256-GCM** with HKDF-SHA256 (zeroized derived keys, `subtle` constant-time comparisons). The random `secret_id` lives only in Slack's button payload; D1 stores only `hash_secret_id(secret_id)` (used as primary key and GCM AAD) and `v1:...` ciphertext.
- **Endpoints:**
  - `GET /` — Minimal readiness status page (`/?check=1` live Doctor checks, workspace hardening flags, and GitHub release checks require an admin session).
  - `GET /setup` — Read-only guided setup page (`no-store`, `noindex`, `form-action 'none'`) with a live 1-click Slack App Manifest deep link derived from `PUBLIC_ORIGIN` or the request origin. Never accepts secrets over HTTP.
  - `GET /upgrade` — Mobile-first app upgrade status page showing granted vs. missing bot scopes, App Home / `/events` status, 1-tap Manifest YAML copy + Slack deep links, and (when authenticated via `/upgrade#<handoff>` → `POST /upgrade/session` `__Host-sm_upgrade_session` cookie) optional 1-tap Manifest Sync and OAuth reinstall controls.
  - `POST /upgrade/session` — Same-origin endpoint exchanging a 5-minute fragment handoff token for the `HttpOnly` `__Host-sm_upgrade_session` cookie.
  - `POST /upgrade/sync-manifest` — Admin-session + same-origin + session-bound HMAC CSRF-protected endpoint rotating `SLACK_CONFIG_REFRESH_TOKEN` (optimistic CAS) and calling `apps.manifest.update`.
  - `POST /oauth/install` & `GET /oauth/callback` — Optional `POST`-only single-workspace OAuth v2 reinstall flow (admin-session + same-origin + session-bound CSRF + cookie state + strict workspace/app ID pinning + callback admin re-check) saving the fresh `xoxb-` token encrypted in D1.
  - `GET /health` — Minimal JSON readiness check (`{ status, version, d1, configured, events_verified, upgrade_needed }`).
  - `GET /logo.svg`, `GET /logo.png`, `GET /favicon.ico` — Embedded brand assets (`logo.svg` served with `CSP: default-src 'none'; sandbox`; full-bleed 1024×1024 PNG for Slack App Icon upload).
  - `GET /s` — Bot-safe external one-time secret reveal page (nonce CSP, `no-store`, `noindex`, COOP, HSTS; reads `#<secret_id>` fragment client-side only and clears it on error or reveal click).
  - `GET /api/s/status/:id_hash` — Read-only status endpoint returning expiry and optional label for an unopened web-link secret without burning it (rate-limited).
  - `POST /api/s/reveal` — Same-origin, `application/json`-only, rate-limited endpoint that atomically burns and decrypts a web-link secret by `secret_id` (optionally triggers a Slack DM alert if enabled by the sender).
  - `POST /slash` — Slack slash command handler (default `/secret`, configurable via `SLACK_COMMAND`). Honors per-user `always_open_modal`, default expiry, and default delivery preferences.
  - `POST /interactive` — Slack Block Kit interaction handler (`block_actions` + `view_submission`, including the `Quick expiry` selector, `⚙️ Settings` stacked preferences modal, external API token modals with expiry/scope options and read-only created-token display, and App Home actions including `🩺 Run Doctor`).
  - `POST /events` — Slack Events API endpoint (`url_verification` + `app_home_opened` publishing the per-user App Home tab with defaults and revocable active external links).
  - `POST /api/v1/secrets` — Bearer-authenticated, rate-limited REST endpoint (`no-store`) to create and deliver a burn-on-read secret envelope to Slack (`channel`, `user`, or `email`, using `POST` form body for `users.lookupByEmail`) or return a web link (`"link": true`), enforcing token expiry and `allowed_modes`/`allowed_targets` scoping. Sender attribution always comes from the token's registered `name` in D1.
  - `DELETE /api/v1/secrets/:id_hash` — Bearer-authenticated, rate-limited endpoint (`no-store`) to revoke an unopened secret owned by the calling API token.

## Security Rules (Non-Negotiable)

1. **Never** print, echo, commit, or write `SLACK_SIGNING_SECRET`, `SLACK_BOT_TOKEN`, `APP_ENCRYPTION_KEY`, `SLACK_CLIENT_SECRET`, or `SLACK_CONFIG_REFRESH_TOKEN` to logs, source files, or shell history arguments. Always pass secrets to `wrangler secret put` via stdin.
2. **Never** log secret plaintext, `secret_id`, or raw Slack webhook payloads.
3. **Never** commit `wrangler.local*.jsonc`, `.dev.vars`, `slack/manifest.yaml`, or `build/`.
4. Use the project-local Wrangler v4 binary (`./node_modules/.bin/wrangler` or `npx wrangler`), **never** a stale global `wrangler` v2/v3 install.
5. Do **not** add `strip = true` to `[profile.release]` in `Cargo.toml` (`worker-build` requires custom sections).

---

## Agent Runbook: Deploy from Scratch (99% Automated)

Follow these steps in order. Only ask the human for the two Slack values at Step 6 (and browser login if `wrangler whoami` fails).

### Step 1: Preflight Checks
```bash
node --version          # Requires Node.js 20+ (Wrangler v4)
npm install             # Installs local wrangler v4 from lockfile
npx wrangler whoami     # If not logged in, instruct the human to run `npx wrangler login`
```

Check whether Rust is needed:
- **Fast path (recommended if the user doesn't have Rust or wants ~15s deploys):** Use prebuilt WASM releases (`./scripts/deploy-prebuilt.sh`). Zero local Rust toolchain required!
- **Source path (if customizing code or deploying a fork):** Requires `rustc` 1.91+, `wasm32-unknown-unknown`, and `worker-build` 0.10.0 (`./scripts/build.sh` installs them automatically if missing).

### Step 2: Create D1 Database & Local Config (Idempotent)
```bash
./scripts/setup-config.sh
# Optional flags: --name my-secretmessage --db-name my-secretmessage-db --command /secret -c wrangler.local.myworkspace.jsonc
```
This creates (or reuses) the D1 database (defaulting to `<name>-db`), writes gitignored `wrangler.local.jsonc` (or the path passed to `-c/--config`) with the real `database_id`, and runs all D1 migrations in `migrations/` remotely.

### Step 3: Auto-Generate and Set `APP_ENCRYPTION_KEY`
Generate a strong random 256-bit key and pipe it directly to Cloudflare without printing it:
```bash
openssl rand -base64 32 | ./node_modules/.bin/wrangler secret put APP_ENCRYPTION_KEY -c wrangler.local.jsonc
```
*(If `openssl` is unavailable, use `node -e "process.stdout.write(require('crypto').randomBytes(32).toString('base64'))"`.)*

### Step 4: Deploy the Worker
- **Prebuilt WASM (fast, zero Rust):**
  ```bash
  ./scripts/deploy-prebuilt.sh
  ```
- **From source:**
  ```bash
  ./scripts/build.sh && ./node_modules/.bin/wrangler deploy -c wrangler.local.jsonc
  ```

Capture the deployed Worker URL printed by Wrangler (e.g. `https://secretmessage.<subdomain>.workers.dev`).

### Step 5: Emit the 1-Click Slack App Setup Link
Tell the human to open:
```text
<WORKER_URL>/setup
```
That page displays a **Create Slack App from Manifest** button pre-filled with `<WORKER_URL>/slash`, `<WORKER_URL>/interactive`, `<WORKER_URL>/events` (App Home + `app_home_opened`), and bot scopes `commands`, `chat:write`, `im:write`, `users:read`, and `users:read.email`.

Ask the human to:
1. Click **Create Slack App from Manifest** → select their Slack workspace → click **Create**.
2. Click **Install to Workspace** → **Allow**.
3. Copy these **two values** (or set them themselves using the commands on `/setup`):
   - **Signing Secret** (*Basic Information → App Credentials*)
   - **Bot User OAuth Token** (*OAuth & Permissions → starts with `xoxb-`*)
4. Optionally download `<WORKER_URL>/logo.png` (or `assets/logo.png`) and upload it under **Basic Information → Display Information → App Icon & Preview** (Slack App Manifests cannot specify an icon URL).

### Step 6: Set the Two Slack Secrets (via stdin)
Once provided (or run directly by the user):
```bash
printf '%s' "$SLACK_SIGNING_SECRET" | ./node_modules/.bin/wrangler secret put SLACK_SIGNING_SECRET -c wrangler.local.jsonc
printf '%s' "$SLACK_BOT_TOKEN" | ./node_modules/.bin/wrangler secret put SLACK_BOT_TOKEN -c wrangler.local.jsonc
```

*(Never echo these variables back into logs or chat.)*

### Step 7: Verify Event Subscriptions (for App Home)
Because Slack checks `<WORKER_URL>/events` during app creation (before `SLACK_SIGNING_SECRET` is set), ask the human to open **Event Subscriptions** in their Slack App settings, click **Retry**, and click **Save Changes** so App Home events start delivering.

### Step 8: Verify with `doctor.sh`
```bash
./scripts/doctor.sh <WORKER_URL>
```
If `SLACK_BOT_TOKEN` is still available in the environment, run:
```bash
SLACK_BOT_TOKEN="$SLACK_BOT_TOKEN" ./scripts/doctor.sh <WORKER_URL>
```
That verifies `GET /health` (`d1: "ok"`, `configured: true`, `events_verified: true`), confirms unsigned `POST /slash` returns `401`, validates the bot token via Slack's `auth.test`, and prints the workspace `team_id`. Users can also click **Run Doctor Check** on `<WORKER_URL>/` (or **🩺 Run Doctor** inside Slack **App Home**).

### Step 9: Optionally Pin `ALLOWED_TEAM_ID` & `ADMIN_USER_IDS`
Offer to add `"ALLOWED_TEAM_ID": "<team_id>"` (and optional `"ADMIN_USER_IDS": "<user_id>"`) under `"vars"` in `wrangler.local.jsonc` and redeploy so the Worker rejects webhooks from any other Slack workspace and restricts token/upgrade management to configured admins.

---

## Update & Customization Flows

### Running Multiple Slack Workspaces in One Cloudflare Account
Each deployment is strictly single-workspace. Use a distinct Worker name and config file per workspace (`--db-name` automatically defaults to `<name>-db`):
```bash
./scripts/setup-config.sh --name secretmessage-acme -c wrangler.local.acme.jsonc
openssl rand -base64 32 | ./node_modules/.bin/wrangler secret put APP_ENCRYPTION_KEY -c wrangler.local.acme.jsonc
./scripts/deploy-prebuilt.sh -c wrangler.local.acme.jsonc
```
Pass `-c wrangler.local.acme.jsonc` to `wrangler secret put`, `./scripts/api-token.sh`, and `./scripts/reset-app-tokens.sh`. (`ratelimits` `namespace_id` values `1001`/`1002` are account-scoped in Cloudflare; override them per config if you want separate IP rate-limit buckets.)

### Updating a Prebuilt Install
See [skills/upgrade-secretmessage/SKILL.md](./skills/upgrade-secretmessage/SKILL.md) for the end-user upgrade skill, or run:
```bash
./scripts/deploy-prebuilt.sh
# Or pin a release tag:
./scripts/deploy-prebuilt.sh --version v0.2.0
```
Existing Worker secrets are untouched; only new D1 migrations are applied.

### Updating a GitHub Fork
1. Click **Sync fork** on GitHub (or `git fetch upstream && git merge upstream/main && git push`).
2. If the fork configured `CLOUDFLARE_API_TOKEN` + `CLOUDFLARE_ACCOUNT_ID` GitHub secrets (and optional `D1_DATABASE_ID` / `WORKER_NAME` repo variables), `.github/workflows/deploy.yml` migrates D1 and deploys — building from source by default on push, or deploying the ~15s verified prebuilt release tarball when `DEPLOY_MODE=prebuilt` or via **Actions → Deploy Fork → `prebuilt`**.

### Updating a Standalone Clone
```bash
./scripts/update-upstream.sh
git push
```
Cloudflare Workers Builds automatically rebuilds and redeploys on push.

### Managing Per-Vendor REST API Tokens
Tokens are stored strictly as domain-separated SHA-256 hashes in D1 (`api_tokens`) with no public admin HTTP route. Manage them either inside Slack (**App Home** or `/secret` → **⚙️ Settings** → **Manage Tokens**, restricted to `ADMIN_USER_IDS` or workspace admins/owners; newly created raw `sm_...` tokens are shown once inside a read-only section modal) or locally via `./scripts/api-token.sh`:
```bash
./scripts/api-token.sh create --name "GitHub Actions" [--expires-in-days 90] [--modes channel] [--targets C0123ABCD]
./scripts/api-token.sh list
./scripts/api-token.sh revoke "GitHub Actions"
```

### Resetting Cached D1 App Tokens
If OAuth bot or Manifest config refresh tokens stored in D1 need to be cleared so static Wrangler secrets take over immediately:
```bash
./scripts/reset-app-tokens.sh [--bot-token|--config-token|--all]
```

### Prebuilt Release Verification
`./scripts/deploy-prebuilt.sh` verifies both SHA-256 checksums and GitHub Artifact Attestations (`gh attestation verify`, set `SKIP_ATTESTATION=1` only if intentionally deploying an unattested release), rejects unsafe archive paths/symlinks, and syncs `migrations/*.sql` before applying remote migrations.

### Switching from Prebuilt to Custom Source Builds
At any time, edit Rust code under `crates/`, run `./scripts/build.sh && ./node_modules/.bin/wrangler deploy -c wrangler.local.jsonc`. Same Worker, same D1 database, same secrets — zero downtime or Slack reconfiguration needed.

---

## Keeping `FEATURES.md` in Sync

Whenever you add, change, or remove any user-visible or operator-visible behavior (Slack UI, web endpoints, REST API limits/options, security/config vars, CLI scripts, migrations, or deployment flows), update [FEATURES.md](./FEATURES.md) following [skills/secretmessage-features/SKILL.md](./skills/secretmessage-features/SKILL.md). Keep it strictly current-state (no per-item version tags or dates) and verify every claim against source code.

---

## Maintainer Release Process

See [skills/release-secretmessage/SKILL.md](./skills/release-secretmessage/SKILL.md) for the full release skill. Quick summary:

1. Ensure clean `main`, synced with `origin/main`, and `ci.yml` is green.
2. Bump `[workspace.package].version` in `Cargo.toml` and `"version"` in `package.json` to match `X.Y.Z`, then refresh `package-lock.json` (`npm install --package-lock-only`) and `Cargo.lock` (`cargo test`). `.github/workflows/release.yml` fails immediately if the tag drifts from either version file.
3. Audit [FEATURES.md](./FEATURES.md) in `audit` mode via [skills/secretmessage-features/SKILL.md](./skills/secretmessage-features/SKILL.md) and bump its `"as of version **X.Y.Z**"` header.
4. Run local checks: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test`, `./scripts/build.sh`, and both `wrangler deploy --dry-run` checks.
5. Commit version changes and `FEATURES.md` (`chore(release): vX.Y.Z`), create an annotated tag (`git tag -a vX.Y.Z -m "Release vX.Y.Z"`), and push both `main` and `vX.Y.Z`.
6. Watch `release.yml` (`gh run list --workflow release.yml --limit 3` / `gh run watch`) and verify `gh release view vX.Y.Z --json tagName,url,assets` includes both `secretmessage-wasm.tar.gz` and `secretmessage-wasm.tar.gz.sha256`.

---

## Local Verification Commands

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test                                         # Fast native core unit tests
./scripts/build.sh                                 # Release WASM build
npx wrangler deploy --dry-run                      # Validate source config & bundle
npx wrangler deploy --dry-run -c wrangler.prebuilt.jsonc
```
