#!/usr/bin/env bash
set -euo pipefail

WORKER_URL="${1:-${APP_URL:-}}"
UPSTREAM_REPO="${UPSTREAM_REPO:-neufeldtech/secretmessage-hosted}"

if [ -z "${WORKER_URL}" ]; then
  echo "Usage: $0 <https://your-worker.workers.dev>" >&2
  echo "   or: APP_URL=https://your-worker.workers.dev $0" >&2
  exit 1
fi

WORKER_URL="${WORKER_URL%/}"
FAILURES=0

echo "==> Checking ${WORKER_URL}/health ..."
HEALTH_BODY="$(curl -sS -w '\n%{http_code}' "${WORKER_URL}/health")"
HEALTH_CODE="$(printf '%s\n' "${HEALTH_BODY}" | tail -n 1)"
HEALTH_JSON="$(printf '%s\n' "${HEALTH_BODY}" | sed '$d')"

echo "    HTTP ${HEALTH_CODE}: ${HEALTH_JSON}"
if [ "${HEALTH_CODE}" != "200" ]; then
  echo "    FAIL: /health did not return HTTP 200" >&2
  FAILURES=$((FAILURES + 1))
else
  eval_out="$(printf '%s' "${HEALTH_JSON}" | node -e '
  const fs = require("fs");
  const d = JSON.parse(fs.readFileSync(0, "utf8"));
  console.log(`VERSION=${d.version || "unknown"}`);
  console.log(`D1=${d.d1 || "unknown"}`);
  console.log(`CONFIGURED=${d.configured === true ? "true" : "false"}`);
  console.log(`MISSING=${Array.isArray(d.missing_secrets) ? d.missing_secrets.join(",") : ""}`);
  console.log(`UPGRADE_NEEDED=${d.upgrade_needed === true ? "true" : "false"}`);
  console.log(`MISSING_SCOPES=${Array.isArray(d.missing_scopes) ? d.missing_scopes.join(",") : ""}`);
  console.log(`OAUTH_CONFIGURED=${d.oauth_configured === true ? "true" : "false"}`);
  console.log(`MANIFEST_SYNC=${d.manifest_sync_configured === true ? "true" : "false"}`);
  console.log(`TOKEN_SOURCE=${d.token_source || "unknown"}`);
  console.log(`EVENTS_VERIFIED=${d.events_verified === true ? "true" : "false"}`);
  ' 2>/dev/null || true)"
  VERSION="$(printf '%s\n' "${eval_out}" | sed -n 's/^VERSION=//p')"
  D1_STATUS="$(printf '%s\n' "${eval_out}" | sed -n 's/^D1=//p')"
  CONFIGURED="$(printf '%s\n' "${eval_out}" | sed -n 's/^CONFIGURED=//p')"
  MISSING="$(printf '%s\n' "${eval_out}" | sed -n 's/^MISSING=//p')"
  UPGRADE_NEEDED="$(printf '%s\n' "${eval_out}" | sed -n 's/^UPGRADE_NEEDED=//p')"
  MISSING_SCOPES="$(printf '%s\n' "${eval_out}" | sed -n 's/^MISSING_SCOPES=//p')"
  OAUTH_CONFIGURED="$(printf '%s\n' "${eval_out}" | sed -n 's/^OAUTH_CONFIGURED=//p')"
  MANIFEST_SYNC="$(printf '%s\n' "${eval_out}" | sed -n 's/^MANIFEST_SYNC=//p')"
  TOKEN_SOURCE="$(printf '%s\n' "${eval_out}" | sed -n 's/^TOKEN_SOURCE=//p')"
  EVENTS_VERIFIED="$(printf '%s\n' "${eval_out}" | sed -n 's/^EVENTS_VERIFIED=//p')"

  if [ "${D1_STATUS}" != "ok" ]; then
    echo "    FAIL: D1 status is '${D1_STATUS}'" >&2
    FAILURES=$((FAILURES + 1))
  fi
  if [ "${CONFIGURED}" != "true" ]; then
    echo "    FAIL: Missing required secrets: ${MISSING}" >&2
    echo "          Visit ${WORKER_URL}/setup for guided Slack setup." >&2
    FAILURES=$((FAILURES + 1))
  else
    echo "    OK: D1 healthy and all 3 required secrets are configured (token_source=${TOKEN_SOURCE}, oauth=${OAUTH_CONFIGURED}, manifest_sync=${MANIFEST_SYNC})."
  fi
  if [ "${UPGRADE_NEEDED}" = "true" ]; then
    echo "    WARN: Slack app upgrade needed (missing_scopes=${MISSING_SCOPES:-none})."
    echo "          Visit ${WORKER_URL}/upgrade (or tap Update App inside /secret)."
  fi
  if [ "${CONFIGURED}" = "true" ] && [ "${EVENTS_VERIFIED}" != "true" ]; then
    echo "    WARN: Slack Event Subscriptions (/events) are not verified yet — App Home won't load until verified."
    echo "          Open Event Subscriptions in your Slack App settings, click Retry, and click Save Changes."
  fi

  LATEST_TAG="$(curl -fsSL "https://api.github.com/repos/${UPSTREAM_REPO}/releases/latest" 2>/dev/null | node -e '
  const fs = require("fs");
  try {
    const d = JSON.parse(fs.readFileSync(0, "utf8"));
    if (d.tag_name) process.stdout.write(d.tag_name);
  } catch {}
  ' || true)"
  if [ -n "${LATEST_TAG}" ]; then
    if [ "v${VERSION}" = "${LATEST_TAG}" ] || [ "${VERSION}" = "${LATEST_TAG}" ]; then
      echo "    OK: Running latest release (${LATEST_TAG})."
    else
      echo "    INFO: Deployed version is '${VERSION}', latest release is '${LATEST_TAG}'."
    fi
  fi
fi

echo "==> Checking unsigned POST ${WORKER_URL}/slash is rejected..."
SLASH_CODE="$(curl -sS -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/x-www-form-urlencoded' -d 'command=%2Fsecret&text=probe' "${WORKER_URL}/slash")"
if [ "${SLASH_CODE}" = "401" ]; then
  echo "    OK: Unsigned request rejected with HTTP 401."
else
  echo "    FAIL: Expected HTTP 401 for unsigned /slash request, got ${SLASH_CODE}" >&2
  FAILURES=$((FAILURES + 1))
fi

if [ -n "${SLACK_BOT_TOKEN:-}" ]; then
  echo "==> Checking Slack bot token via auth.test (token not printed)..."
  AUTH_JSON="$(curl -fsS -X POST -H "Authorization: Bearer ${SLACK_BOT_TOKEN}" https://slack.com/api/auth.test)"
  AUTH_OUT="$(printf '%s' "${AUTH_JSON}" | node -e '
  const fs = require("fs");
  const d = JSON.parse(fs.readFileSync(0, "utf8"));
  console.log(`OK=${d.ok === true ? "true" : "false"}`);
  console.log(`TEAM=${d.team || ""}`);
  console.log(`TEAM_ID=${d.team_id || ""}`);
  console.log(`BOT_ID=${d.bot_id || ""}`);
  console.log(`ERR=${d.error || ""}`);
  ')"
  AUTH_OK="$(printf '%s\n' "${AUTH_OUT}" | sed -n 's/^OK=//p')"
  TEAM_NAME="$(printf '%s\n' "${AUTH_OUT}" | sed -n 's/^TEAM=//p')"
  TEAM_ID="$(printf '%s\n' "${AUTH_OUT}" | sed -n 's/^TEAM_ID=//p')"
  BOT_ID="$(printf '%s\n' "${AUTH_OUT}" | sed -n 's/^BOT_ID=//p')"
  AUTH_ERR="$(printf '%s\n' "${AUTH_OUT}" | sed -n 's/^ERR=//p')"

  if [ "${AUTH_OK}" = "true" ]; then
    echo "    OK: Connected to Slack workspace '${TEAM_NAME}' (${TEAM_ID})."
    echo "    TIP: Optionally pin ALLOWED_TEAM_ID=${TEAM_ID} in wrangler.local.jsonc vars."
    if [ -n "${BOT_ID}" ]; then
      BOT_JSON="$(curl -fsS -H "Authorization: Bearer ${SLACK_BOT_TOKEN}" "https://slack.com/api/bots.info?bot=${BOT_ID}" 2>/dev/null || true)"
      ICON_STATUS="$(printf '%s' "${BOT_JSON}" | node -e '
      const fs = require("fs");
      try {
        const d = JSON.parse(fs.readFileSync(0, "utf8"));
        if (d.ok !== true || !d.bot || !d.bot.icons) process.exit(0);
        const url = d.bot.icons.image_72 || d.bot.icons.image_48 || d.bot.icons.image_36 || "";
        if (!url) process.exit(0);
        const host = new URL(url).hostname;
        if (host === "avatars.slack-edge.com") console.log("custom");
        else if (host === "a.slack-edge.com") console.log("default");
      } catch {}
      ' || true)"
      if [ "${ICON_STATUS}" = "custom" ]; then
        echo "    OK: Custom Slack app icon detected."
      elif [ "${ICON_STATUS}" = "default" ]; then
        echo "    TIP: Slack app is still using the default robot icon."
        echo "         Download ${WORKER_URL}/logo.png?download=1 and upload under Basic Information → Display Information → App Icon & Preview."
      fi
    fi
  else
    echo "    FAIL: Slack auth.test failed: ${AUTH_ERR}" >&2
    FAILURES=$((FAILURES + 1))
  fi
else
  echo "    SKIP: Set SLACK_BOT_TOKEN in env to also verify Slack auth.test."
fi

if [ "${FAILURES}" -gt 0 ]; then
  echo "==> Doctor found ${FAILURES} issue(s)." >&2
  exit 1
fi

echo "==> All checks passed!"
