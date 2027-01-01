---
name: setup-secretmessage
description: Set up, verify, or update a self-hosted secretmessage-hosted Slack app on Cloudflare Workers (Rust + D1). Use when a user asks to deploy, configure, connect to Slack, diagnose, or upgrade their Secret Message Worker.
---

# Set Up Secret Message on Cloudflare Workers

Follow the complete runbook in [AGENTS.md](../../AGENTS.md) step by step:

1. **Preflight:** Verify Node.js 20+, run `npm install`, and confirm `npx wrangler whoami` (ask the user to run `npx wrangler login` if unauthenticated).
2. **Choose deploy path:**
   - Default to **prebuilt WASM** (`./scripts/deploy-prebuilt.sh`) when no local customizations are requested — zero Rust toolchain needed and deploys in ~15 seconds.
   - Use **source build** (`./scripts/build.sh` + `npx wrangler deploy -c wrangler.local.jsonc`) if the user wants custom code changes.
3. **Provision D1 & local config:** Run `./scripts/setup-config.sh` (idempotent; creates `wrangler.local.jsonc` and applies all D1 migrations in `migrations/`). For an additional Slack workspace in the same Cloudflare account, pass `--name secretmessage-<workspace> -c wrangler.local.<workspace>.jsonc` (which automatically creates `<name>-db`) and pass `-c wrangler.local.<workspace>.jsonc` to `wrangler secret put`, `deploy-prebuilt.sh`, `api-token.sh`, and `reset-app-tokens.sh`.
4. **Generate `APP_ENCRYPTION_KEY`:** Pipe `openssl rand -base64 32` directly into `./node_modules/.bin/wrangler secret put APP_ENCRYPTION_KEY -c wrangler.local.jsonc`. Never print the key.
5. **Deploy:** Deploy the Worker and capture its `https://*.workers.dev` URL.
6. **Slack App setup (only human step):** Give the user `<WORKER_URL>/setup` so they can click the pre-filled **Create Slack App from Manifest** link, install it to their workspace, optionally upload `<WORKER_URL>/logo.png` under **Basic Information → Display Information → App Icon & Preview** (Slack manifests cannot specify an icon URL), and supply:
   - `SLACK_SIGNING_SECRET`
   - `SLACK_BOT_TOKEN` (`xoxb-...`)
7. **Store Slack secrets via stdin:** Pipe both secrets into `wrangler secret put ... -c wrangler.local.jsonc` without logging or echoing their values.
8. **Verify Event Subscriptions (for App Home):** Because Slack checks `<WORKER_URL>/events` during app creation before `SLACK_SIGNING_SECRET` exists, instruct the user to open **Event Subscriptions** in Slack App settings, click **Retry**, and click **Save Changes**.
9. **Verify:** Run `./scripts/doctor.sh <WORKER_URL>` (optionally pass `SLACK_BOT_TOKEN` via env to verify `auth.test` and discover `ALLOWED_TEAM_ID`). Users can also click **Run Doctor Check** on `<WORKER_URL>/` (or **🩺 Run Doctor** inside Slack **App Home**).
10. **Optional hardening & extras:** Offer to pin `ALLOWED_TEAM_ID` (and optional `ADMIN_USER_IDS`) in `wrangler.local.jsonc` vars and redeploy. Note that REST API tokens can be managed right inside Slack (**App Home** or `/secret` → **⚙️ Settings** → **Manage Tokens**), and phone-only OAuth reinstalls / Manifest Auto-Sync can be enabled by adding `SLACK_CLIENT_ID`, `SLACK_CLIENT_SECRET`, and `SLACK_CONFIG_REFRESH_TOKEN`.
