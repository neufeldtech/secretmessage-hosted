#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"

WRANGLER_BIN="${REPO_ROOT}/node_modules/.bin/wrangler"
if [ -x "${WRANGLER_BIN}" ]; then
  WRANGLER_CMD=("${WRANGLER_BIN}")
else
  WRANGLER_CMD=(npx --yes wrangler@^4)
fi

DEFAULT_CONFIG="${REPO_ROOT}/wrangler.jsonc"
if [ -f "${REPO_ROOT}/wrangler.local.jsonc" ]; then
  DEFAULT_CONFIG="${REPO_ROOT}/wrangler.local.jsonc"
fi

usage() {
  cat >&2 <<'EOF'
Clear cached OAuth / config refresh tokens from D1 app_state so static Wrangler secrets take effect immediately.

Usage:
  ./scripts/reset-app-tokens.sh [--bot-token|--config-token|--all] [--local|--remote] [-c <wrangler-config>]

Options:
  --bot-token         Clear encrypted OAuth bot token (bot_token_enc)
  --config-token      Clear encrypted Manifest config refresh token (config_refresh_token_enc)
  --all               Clear both cached tokens (default if no token flag is passed)
  --remote            Operate on the remote D1 database (default)
  --local             Operate on the local dev D1 database
  -c, --wrangler-config  Path to Wrangler config file (defaults to wrangler.local.jsonc if present)
EOF
  exit 1
}

CLEAR_BOT=false
CLEAR_CONFIG=false
TARGET_FLAG="--remote"
CONFIG_PATH="${DEFAULT_CONFIG}"

while [ $# -gt 0 ]; do
  case "$1" in
    --bot-token)
      CLEAR_BOT=true
      shift
      ;;
    --config-token)
      CLEAR_CONFIG=true
      shift
      ;;
    --all)
      CLEAR_BOT=true
      CLEAR_CONFIG=true
      shift
      ;;
    --local)
      TARGET_FLAG="--local"
      shift
      ;;
    --remote)
      TARGET_FLAG="--remote"
      shift
      ;;
    -c|--wrangler-config)
      [ $# -ge 2 ] || usage
      CONFIG_PATH="$2"
      shift 2
      ;;
    -h|--help)
      usage
      ;;
    *)
      echo "Unknown argument: $1" >&2
      usage
      ;;
  esac
done

if [ "${CLEAR_BOT}" = false ] && [ "${CLEAR_CONFIG}" = false ]; then
  CLEAR_BOT=true
  CLEAR_CONFIG=true
fi

NOW_TS="$(node -e 'process.stdout.write(String(Math.floor(Date.now() / 1000)))')"
SET_CLAUSES=()
if [ "${CLEAR_BOT}" = true ]; then
  SET_CLAUSES+=("bot_token_enc = NULL")
fi
if [ "${CLEAR_CONFIG}" = true ]; then
  SET_CLAUSES+=("config_refresh_token_enc = NULL")
fi
SET_CLAUSES+=("updated_at = ${NOW_TS}")

JOINED_SET="$(IFS=', '; echo "${SET_CLAUSES[*]}")"
SQL="UPDATE app_state SET ${JOINED_SET} WHERE id = 1;"

"${WRANGLER_CMD[@]}" d1 execute DB "${TARGET_FLAG}" -c "${CONFIG_PATH}" --command "${SQL}" >/dev/null
echo "Cleared D1 cached app_state token(s): ${JOINED_SET}. Static Wrangler secrets will take effect immediately."
