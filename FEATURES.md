# Secret Message (Self-Hosted) — full feature list

A consolidated list of what Secret Message (Self-Hosted) can do, as of version **0.3.12**
(plus changes in development on `main`). This document describes what is implemented in
the code, not what is planned.

Contents
- [Slack secret messaging](#slack-secret-messaging)
- [External one-time web links (/s)](#external-one-time-web-links-s)
- [Slack App Home and personal settings](#slack-app-home-and-personal-settings)
- [Inbound REST API](#inbound-rest-api)
- [Security and cryptography](#security-and-cryptography)
- [Deployment, setup, and upgrades](#deployment-setup-and-upgrades)
- [Operations, CLI tools, and platform](#operations-cli-tools-and-platform)

---

## Slack secret messaging

- **Slash command composer (`/secret`)**: opens the **Send a Secret** modal in any Slack
  channel or DM (command name configurable via `SLACK_COMMAND`). Passing inline text
  (`/secret <text>`) either pre-fills the composer or sends immediately, depending on each
  user's personal inline-mode preference.
- **Character limits**: the Slack modal `plain_text_input` accepts up to **3,000
  characters** (Slack's platform limit). Inline instant-send (`/secret <text>` in instant
  mode), the REST API, and chunked ephemeral reveals support up to **10,000 characters**.
- **Optional non-secret label**: attaches a display label (up to 140 characters, no control
  characters) shown on the envelope or external link page before opening.
- **Delivery modes**: choose **Post in this Slack channel**, **External one-time link (DM
  me when opened)**, or **External one-time link (no notification)**.
- **Expiration controls**: pick an exact date and time via **Expires at**
  (`datetimepicker`) or jump with **Quick expiry** presets (`4h`, `1d`, `7d`, `14d`,
  `30d`; default `7d`, maximum 30 days).
- **Burn-on-read envelopes**: channel posts show only the sender, optional label, expiry,
  and a **Read message** button. Clicking it executes an atomic `DELETE ... RETURNING` in
  D1 so the secret can be read at most once.
- **Chunked ephemeral reveal**: revealed secrets appear privately to the reader in
  `plain_text` Block Kit sections (`emoji: false`, up to 2,900 characters per block and
  10,000 characters total) with a **Delete message** button to dismiss the ephemeral copy.

## External one-time web links (/s)

- **URL fragment key transport**: the random `secret_id` travels strictly in the URL
  `#fragment` (`https://<worker>/s#<secret_id>`), so it is never sent on `GET /s`, never
  stored in D1, and never logged.
- **Bot-safe click-to-reveal**: `GET /api/s/status/:id_hash` checks expiry and optional
  label without burning the secret, preventing Slack unfurlers and email scanners from
  consuming it. Revealing requires an explicit **Reveal Secret** click sending
  `POST /api/s/reveal` (same-origin, `application/json` only).
- **Browser cleanup and copy**: the client script clears the `#fragment` on reveal or
  error and provides a one-click **Copy Secret** button.
- **DM-on-open alerts**: senders using **External one-time link (DM me when opened)**
  receive a Slack DM when the recipient reveals the secret. If required DM scopes are
  missing, the ephemeral response warns the sender and includes an admin update link.
- **Instant revocation**: unopened external links can be deleted from the ephemeral
  **Revoke link** button in Slack or from the sender's **App Home** tab.

## Slack App Home and personal settings

- **Events API integration (`POST /events`)**: handles `url_verification` and
  `app_home_opened` to publish each user's live **App Home** tab.
- **Personal defaults**: every user configures **Inline `/secret <text>` behavior** (open
  composer pre-filled or send immediately), **Default expiry** (`4h`/`1d`/`7d`/`14d`/
  `30d`), and **Default delivery** directly on **App Home** or via **⚙️ Settings** inside
  the `/secret` modal. Preferences persist per user in D1 (`user_preferences`).
- **Active external links**: lists up to 15 of the user's unopened external one-time links
  with expiry, DM-on-open indicator, and a 1-click **Revoke** button.
- **Admin API token management and teammate hint**: admins see **External API tokens** on
  **App Home** (with **+ Create Token** and **📖 API Usage** buttons) and inside **⚙️
  Settings** (**Manage Tokens** and **📖 API Usage**). Lists up to the 20 newest active
  tokens with prefix, created/last-used/expiry timestamps, scope summary, and
  confirmation-guarded **Revoke**. Non-admin teammates see a discovery hint directing them
  to workspace admins if they need an API token.
- **Overview links (`secretmessage.xyz`)**: App Home, **⚙️ Settings**, the **API Usage**
  modal, Slack manifest `long_description` (About tab), and Worker web pages (`/s`, `/`,
  `/setup`, `/upgrade`, `/oauth/callback`) include links to `https://secretmessage.xyz`.
- **Admin Doctor panel (`App health (Doctor)`)**: displays running version vs. latest
  GitHub Release (cached daily by cron, with clickable release notes link, up-to-date
  checkmark, and **⬆️ How to Upgrade** modal button when outdated), granted/missing bot scopes, `/events` verification status, custom app
  icon detection (with **Download Logo PNG** and **Open Display Settings** buttons when the
  default Slack icon is still set), bot token source (`worker_secret` or `oauth_d1`), live
  `auth.test` status on **🩺 Run Doctor**, hardening flags (`ALLOWED_TEAM_ID`,
  `ADMIN_USER_IDS`, OAuth / Manifest Sync), and weak-key warnings (`APP_ENCRYPTION_KEY`
  under 32 bytes).

## Inbound REST API

- **Create secret endpoint (`POST /api/v1/secrets`)**: accepts `Authorization: Bearer
  sm_...` and `Content-Type: application/json`, returning HTTP `201` with `id_hash`,
  `expires_at`, and either `channel`/`ts` (Slack delivery) or `url` (external link).
- **Four delivery targets**: supply exactly one of `channel` (ID `C`/`G` recommended for
  private channels, or lowercase `#name`), `user` (Slack user ID `U`/`W`), `email`
  (`POST` form-encoded `users.lookupByEmail`), or `"link": true` (bot-safe external URL).
- **Payload limits and optional fields**: accepts `secret` up to **10,000 characters**,
  optional `label` (max 140 characters, no control characters), and either
  `expires_in_seconds` or `expires_at` (Unix seconds, up to 30 days; default 7 days).
- **Lenient JSON coercion**: `link` accepts booleans, `0`/`1`, `null`, or trimmed
  case-insensitive strings (`"true"`, `"false"`, `"1"`, `"0"`, `"yes"`, `"no"`, or `""`);
  `expires_in_seconds` and `expires_at` accept integers, `null`, or trimmed integer
  strings (empty string treated as omitted). Invalid values return HTTP `400`.
- **Non-spoofable sender attribution**: Slack envelopes delivered via the REST API always
  display the calling token's registered `name` from D1, ignoring caller-supplied sender
  fields.
- **Per-vendor scoped tokens**: tokens are stored strictly as domain-separated SHA-256
  hashes in D1 (`api_tokens`) with audit columns (`created_by_user_id`,
  `revoked_by_user_id`), optional expiration (`1..3650` days; Slack UI presets `30 days`,
  `90 days`, `1 year`, `Never expires`, default `90 days`), optional `allowed_modes`
  (`channel`, `user`, `email`, `link`), and optional `allowed_targets` (up to 50 targets).
  Target-scoped tokens block `"link": true` unless `link` is explicitly included in
  `allowed_modes`.
- **In-Slack API documentation and quick start**: creating a token in Slack shows the raw
  `sm_...` bearer token once in a read-only section modal alongside a scope-aware `curl`
  snippet tailored to the token's allowed modes and targets. Admins can open the read-only
  **📖 API Usage** modal anytime without creating a token.
- **Owner-scoped revocation (`DELETE /api/v1/secrets/:id_hash`)**: revokes an unopened
  secret created by the calling API token.

## Security and cryptography

- **Split-key + pepper AES-256-GCM**: generates a fresh 256-bit `secret_id` and 96-bit
  nonce per secret via Web Crypto. D1 stores only `id_hash =
  SHA-256("secretmessage:v1:id:" || secret_id)` (primary key and GCM AAD) and `v1:`
  ciphertext encrypted with an HKDF-SHA256 key derived from `secret_id` and
  `APP_ENCRYPTION_KEY`.
- **Zero-secret storage and logging**: plaintext secrets, raw `secret_id` values, raw API
  tokens, signing secrets, bot tokens, and raw webhook payloads are never stored in D1 or
  written to logs. Derived keys and rejected plaintext buffers are zeroized with
  `zeroize`; comparisons use `subtle`.
- **Key rotation and separation**: `APP_ENCRYPTION_KEY_PREV` allows zero-downtime
  decryption fallback while rotating `APP_ENCRYPTION_KEY`; `ADMIN_SIGNING_KEY` separates
  admin/OAuth/CSRF HMAC signing from the encryption pepper.
- **Webhook verification and SSRF protection**: Slack requests verify HMAC-SHA256
  (`v0=...`) within a ±300-second window (overflow-safe `abs_diff`). Outbound
  `response_url` posts require `https://hooks.slack.com/` on the default port under
  `/commands/` or `/actions/`.
- **Single-workspace pinning and fail-closed admin auth**: webhooks are pinned to
  `ALLOWED_TEAM_ID` and write-once `app_state.team_id`/`app_id`. Admin operations require
  membership in `ADMIN_USER_IDS` or Slack workspace admin/owner status via `users.info`
  (failing closed when `users:read` is missing or the lookup fails).
- **Native Workers rate limiting**: enforces Cloudflare Workers `ratelimits` bindings on
  Free and paid plans (`PUBLIC_RATE_LIMITER`: 30 req / 60s for `/api/s/*`, `/upgrade/*`,
  `/oauth/*`, `/?check=1`, and unauthenticated `/api/v1/*`; `API_RATE_LIMITER`: 60 req /
  60s per IP and per `token_id` on `/api/v1/*`).
- **Browser and session hardening**: serves `/s`, `/setup`, and `/upgrade` with nonce
  CSP, `Cache-Control: no-store`, `X-Robots-Tag: noindex`, COOP, and HSTS. Embedded
  `/logo.svg` uses `CSP: default-src 'none'; sandbox`. Admin browser links hand off
  5-minute tokens via `#fragment` exchanged at `POST /upgrade/session` for an `HttpOnly`
  `__Host-sm_upgrade_session` cookie, with session-bound HMAC CSRF checks on
  `POST /upgrade/sync-manifest` and `POST /oauth/install`.
- **Encrypted operational token fallback**: optional OAuth v2 bot tokens and Manifest
  config refresh tokens stored in `app_state` use domain-separated AES-256-GCM (`t1:...`)
  and automatically fall back to static Wrangler secrets on disconnect or rotation error.

## Deployment, setup, and upgrades

- **Three install paths**: AI agent runbook (`AGENTS.md` +
  `skills/setup-secretmessage/SKILL.md` + `skills/upgrade-secretmessage/SKILL.md`),
  prebuilt WASM CLI (`./scripts/deploy-prebuilt.sh`), and fork + GitHub Actions
  (`.github/workflows/deploy.yml` supporting both source builds with Cargo cache and
  ~15s verified `prebuilt` deploys via `DEPLOY_MODE=prebuilt` or `workflow_dispatch`).
- **Verified prebuilt releases**: `./scripts/deploy-prebuilt.sh` downloads
  `secretmessage-wasm.tar.gz` and `.sha256`, verifies SHA-256 checksums and GitHub
  Artifact Attestations (`gh attestation verify`; `SKIP_ATTESTATION=1` to bypass), rejects
  unsafe archive paths/symlinks, and syncs `migrations/*.sql` before applying remote
  migrations.
- **Guided `/setup` page**: read-only setup checklist (never accepts secrets over HTTP)
  showing live D1, secrets, and `/events` status badges, a 1-click **Create Slack App from
  Manifest** deep link, embedded manifest YAML, 1-click **Copy** buttons, and
  `/logo.png?download=1` (1024×1024 PNG) for Slack App Icon upload.
- **Mobile-first `/upgrade` page**: shows a **Worker Software Update Available** card
  (with 1-click copy for the AI agent upgrade prompt and `./scripts/deploy-prebuilt.sh`)
  when a newer GitHub Release exists, plus granted vs. missing bot scopes, App Home and
  `/events` status, 1-tap Manifest YAML copy, Slack deep links, optional 1-tap
  `apps.manifest.update` (optimistic CAS rotation of `SLACK_CONFIG_REFRESH_TOKEN`), and
  optional single-workspace OAuth v2 reinstall (`POST /oauth/install` +
  `GET /oauth/callback` with cookie state, workspace/app pinning, and callback admin
  re-check).
- **Readiness endpoints**: unauthenticated `GET /health` returns minimal JSON (`status`,
  `version`, `d1`, `configured`, `events_verified`, `upgrade_needed`), and `GET /` shows
  readiness status (`/?check=1` live Doctor checks and release checks require an admin
  session). Optional `PUBLIC_ORIGIN` pins generated manifest, link, and OAuth URLs.

## Operations, CLI tools, and platform

- **Runtime and storage**: Rust compiled to WebAssembly (`worker` 0.10 / `worker-build`
  0.10) on Cloudflare Workers with Cloudflare D1 (`DB` binding) across 4 tables
  (`secrets`, `api_tokens`, `user_preferences`, `app_state`) managed by
  `migrations/0001_init.sql` through `migrations/0009_release_check_cache.sql`.
- **Daily maintenance cron**: Cron Trigger (`0 3 * * *` UTC) purges expired rows from
  D1 and caches the latest upstream GitHub Release tag in `app_state` for passive admin
  update notices.
- **CLI scripts**: `scripts/setup-config.sh` (idempotent D1 provisioning, `<name>-db`
  auto-naming, `-c / --config` multi-workspace config files defaulting to
  `wrangler.local.jsonc`, and migrations), `scripts/build.sh` (release WASM build),
  `scripts/deploy-prebuilt.sh` (verified prebuilt deploy/update with `-c / --config`),
  `scripts/doctor.sh` (live `/health`, unsigned `401`, optional `auth.test`, and latest
  release check), `scripts/api-token.sh` (`create`/`list`/`revoke` API tokens with expiry
  and scoping), `scripts/reset-app-tokens.sh` (clear cached D1 OAuth/config tokens), and
  `scripts/update-upstream.sh` (pull upstream updates for standalone clones).
- **CI, security auditing, and release automation**: `.github/workflows/ci.yml`
  (`cargo fmt`, `clippy -D warnings`, `cargo test`, WASM build, and both `wrangler
  deploy --dry-run` checks), `.github/workflows/security.yml` (PR and weekly `cargo
  audit` + `npm audit --audit-level=high`), `.github/dependabot.yml` (grouped weekly
  Cargo, npm, and GitHub Actions updates with release cooldowns),
  `.github/workflows/release.yml` (tag/version lockstep check, test, WASM tarball,
  SHA-256, SLSA provenance attestation, GitHub Release publishing), and
  `.github/workflows/deploy.yml` (automated fork deploys).
- **Cloudflare Free Plan fit and license**: designed to run within Cloudflare Workers Free
  Plan limits (100k req/day, 10 ms CPU/req, D1, Cron Triggers, and 2 native Rate Limiting
  bindings). MIT licensed.
