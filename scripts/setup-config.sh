#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEFAULT_WORKER_NAME="secretmessage"
DEFAULT_CONFIG_NAME="wrangler.local.jsonc"

cd "${REPO_ROOT}"

WRANGLER_BIN="${REPO_ROOT}/node_modules/.bin/wrangler"
if [ -x "${WRANGLER_BIN}" ]; then
  WRANGLER_CMD=("${WRANGLER_BIN}")
else
  WRANGLER_CMD=(npx --yes wrangler@^4)
fi

WORKER_NAME="${WORKER_NAME:-$DEFAULT_WORKER_NAME}"
DB_NAME="${D1_DB_NAME:-}"
SLACK_COMMAND="${SLACK_COMMAND:-/secret}"
ALLOWED_TEAM_ID="${ALLOWED_TEAM_ID:-}"
CONFIG_DISPLAY="${DEFAULT_CONFIG_NAME}"

usage() {
  cat >&2 <<'EOF'
Usage:
  ./scripts/setup-config.sh [--name WORKER_NAME] [--db-name DB_NAME] [--command /secret] [--allowed-team-id T...] [-c CONFIG_PATH]

Options:
  --name             Worker name (default: secretmessage)
  --db-name          D1 database name (default: <name>-db)
  --command          Slack slash command (default: /secret)
  --allowed-team-id  Optional Slack team ID to pin in vars
  -c, --config       Output Wrangler config path (default: wrangler.local.jsonc)
  -h, --help         Show this help message
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --name)
      [ $# -ge 2 ] || { usage; exit 1; }
      WORKER_NAME="$2"; shift 2 ;;
    --db-name)
      [ $# -ge 2 ] || { usage; exit 1; }
      DB_NAME="$2"; shift 2 ;;
    --command)
      [ $# -ge 2 ] || { usage; exit 1; }
      SLACK_COMMAND="$2"; shift 2 ;;
    --allowed-team-id)
      [ $# -ge 2 ] || { usage; exit 1; }
      ALLOWED_TEAM_ID="$2"; shift 2 ;;
    -c|--config)
      [ $# -ge 2 ] || { usage; exit 1; }
      CONFIG_DISPLAY="$2"; shift 2 ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      echo "Unknown argument: $1" >&2
      usage
      exit 1 ;;
  esac
done

if [ -z "${DB_NAME}" ]; then
  DB_NAME="${WORKER_NAME}-db"
fi

case "${CONFIG_DISPLAY}" in
  /*) LOCAL_CONFIG="${CONFIG_DISPLAY}" ;;
  *) LOCAL_CONFIG="${REPO_ROOT}/${CONFIG_DISPLAY}" ;;
esac

mkdir -p "$(dirname "${LOCAL_CONFIG}")"

echo "==> Checking Cloudflare authentication..."
"${WRANGLER_CMD[@]}" whoami >/dev/null

echo "==> Looking up D1 database '${DB_NAME}'..."
DB_ID="$("${WRANGLER_CMD[@]}" d1 list --json 2>/dev/null | node -e '
const fs = require("fs");
const name = process.argv[1];
const data = JSON.parse(fs.readFileSync(0, "utf8"));
const match = Array.isArray(data) ? data.find((d) => d.name === name) : null;
if (match && match.uuid) process.stdout.write(match.uuid);
' "${DB_NAME}")"

if [ -z "${DB_ID}" ]; then
  echo "==> Creating D1 database '${DB_NAME}'..."
  CREATE_OUT="$("${WRANGLER_CMD[@]}" d1 create "${DB_NAME}" 2>&1)"
  echo "${CREATE_OUT}"
  DB_ID="$(printf '%s\n' "${CREATE_OUT}" | grep -Eo '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}' | head -n 1 || true)"
fi

if [ -z "${DB_ID}" ]; then
  echo "ERROR: Could not determine database_id for '${DB_NAME}'." >&2
  exit 1
fi

echo "==> Writing ${LOCAL_CONFIG} (gitignored)..."
node -e '
const fs = require("fs");
const [outPath, workerName, dbName, dbId, slackCommand, allowedTeamId] = process.argv.slice(1);
const vars = { SLACK_COMMAND: slackCommand };
if (allowedTeamId) vars.ALLOWED_TEAM_ID = allowedTeamId;
const cfg = {
  "$schema": "node_modules/wrangler/config-schema.json",
  name: workerName,
  main: "build/index.js",
  compatibility_date: "2026-12-30",
  build: {
    command: "./scripts/build.sh"
  },
  d1_databases: [
    {
      binding: "DB",
      database_name: dbName,
      database_id: dbId,
      migrations_dir: "migrations"
    }
  ],
  ratelimits: [
    {
      name: "PUBLIC_RATE_LIMITER",
      namespace_id: "1001",
      simple: {
        limit: 30,
        period: 60
      }
    },
    {
      name: "API_RATE_LIMITER",
      namespace_id: "1002",
      simple: {
        limit: 60,
        period: 60
      }
    }
  ],
  triggers: {
    crons: ["0 3 * * *"]
  },
  observability: {
    enabled: true,
    traces: {
      enabled: true
    }
  },
  vars
};
fs.writeFileSync(outPath, JSON.stringify(cfg, null, 2) + "\n");
' "${LOCAL_CONFIG}" "${WORKER_NAME}" "${DB_NAME}" "${DB_ID}" "${SLACK_COMMAND}" "${ALLOWED_TEAM_ID}"

echo "==> Applying D1 migrations..."
"${WRANGLER_CMD[@]}" d1 migrations apply DB --remote -c "${LOCAL_CONFIG}"

echo "==> Done! Local config written to ${CONFIG_DISPLAY} (worker: ${WORKER_NAME}, db: ${DB_NAME} / ${DB_ID})."
echo "    Remember to set the 3 required secrets before using Slack:"
echo "      openssl rand -base64 32 | npx wrangler secret put APP_ENCRYPTION_KEY -c ${CONFIG_DISPLAY}"
echo "      npx wrangler secret put SLACK_SIGNING_SECRET -c ${CONFIG_DISPLAY}"
echo "      npx wrangler secret put SLACK_BOT_TOKEN -c ${CONFIG_DISPLAY}"
echo "    Then deploy the Worker:"
if [ "${CONFIG_DISPLAY}" = "${DEFAULT_CONFIG_NAME}" ]; then
  echo "      ./scripts/deploy-prebuilt.sh        # fast prebuilt WASM (no Rust needed)"
else
  echo "      ./scripts/deploy-prebuilt.sh -c ${CONFIG_DISPLAY}  # fast prebuilt WASM (no Rust needed)"
fi
echo "      # or from source: ./scripts/build.sh && ./node_modules/.bin/wrangler deploy -c ${CONFIG_DISPLAY}"
