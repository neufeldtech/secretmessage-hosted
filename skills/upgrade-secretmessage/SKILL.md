---
name: upgrade-secretmessage
description: Upgrade an existing self-hosted secretmessage-hosted deployment on Cloudflare Workers (prebuilt WASM, source build, or GitHub fork), apply D1 migrations safely, verify with scripts/doctor.sh, and check whether Slack /upgrade is needed. Use when a self-hoster asks to update or upgrade their Secret Message Worker.
---

# Upgrade Secret Message on Cloudflare Workers

Follow these steps to upgrade an existing single-workspace **secretmessage-hosted** deployment safely. Existing Worker secrets, D1 data, user preferences, API tokens, and your Slack app configuration stay untouched.

## 1. Detect Install Method & Config(s)

```bash
ls -la wrangler.local*.jsonc 2>/dev/null || true
git remote -v
git status --short
```

- If **multiple** `wrangler.local*.jsonc` files exist (multi-workspace Cloudflare account), **stop and ask** the user which config file to upgrade. Never deploy to every workspace config blindly.
- Note the `name` and optional `PUBLIC_ORIGIN` inside the chosen config (or ask for the deployed `https://*.workers.dev` URL).

## 2. Inspect Running vs. Latest Release

```bash
curl -fsSL <WORKER_URL>/health
gh release view --repo neufeldtech/secretmessage-hosted --json tagName,url,body
```

*(If `gh` is unavailable, check https://github.com/neufeldtech/secretmessage-hosted/releases/latest.)*

- Summarize what changed between the running `version` and the target tag.
- Flag any new required Slack scopes, events, or optional environment variables mentioned in the release notes.

## 3. Upgrade the Worker

- **Prebuilt WASM (recommended, ~15s, no Rust needed):**
  ```bash
  ./scripts/deploy-prebuilt.sh -c <CONFIG_FILE>
  # Or pin a specific release tag:
  ./scripts/deploy-prebuilt.sh -c <CONFIG_FILE> --version vX.Y.Z
  ```
  Verifies SHA-256 and GitHub Artifact Attestations (`gh attestation verify`; `SKIP_ATTESTATION=1` only if intentionally bypassing), syncs `migrations/*.sql`, applies any new remote D1 migrations, and deploys.
- **Custom source build (when keeping local Rust edits):**
  ```bash
  git pull --ff-only   # if working tree is clean
  ./scripts/build.sh
  ./node_modules/.bin/wrangler d1 migrations apply DB --remote -c <CONFIG_FILE>
  ./node_modules/.bin/wrangler deploy -c <CONFIG_FILE>
  ```
- **GitHub Fork:**
  - Click **Sync fork → Update branch** on GitHub (uses repo variable `DEPLOY_MODE`, defaulting to `source`), **or**
  - Run **Actions → Deploy Fork** with `deploy_mode: prebuilt` (~15s verified release tarball).

## 4. Verify the Upgraded Deployment

```bash
./scripts/doctor.sh <WORKER_URL>
```

Confirm:
- `GET /health` reports the expected `version`, `d1: "ok"`, `configured: true`, and `events_verified: true`.
- Unsigned `POST /slash` returns `401`.

## 5. Slack Upgrade Check (Only if Needed)

- Check `upgrade_needed` in `/health` (or tap **🩺 Run Doctor** in Slack App Home).
- If `upgrade_needed` is `true` (new Slack scopes or disabled App Home), direct the user to `<WORKER_URL>/upgrade` (or **Update App** inside Slack) to sync the manifest / reinstall.
- If `upgrade_needed` is `false`, confirm no Slack changes are required.
