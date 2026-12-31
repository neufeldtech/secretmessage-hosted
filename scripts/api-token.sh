#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"

WRANGLER_BIN="${REPO_ROOT}/node_modules/.bin/wrangler"
if [ ! -x "${WRANGLER_BIN}" ]; then
  WRANGLER="npx --yes wrangler@^4"
else
  WRANGLER="${WRANGLER_BIN}"
fi

DEFAULT_CONFIG="${REPO_ROOT}/wrangler.jsonc"
if [ -f "${REPO_ROOT}/wrangler.local.jsonc" ]; then
  DEFAULT_CONFIG="${REPO_ROOT}/wrangler.local.jsonc"
fi

usage() {
  cat >&2 <<'EOF'
Usage:
  ./scripts/api-token.sh create --name "<Vendor Name>" [--local|--remote] [-c <config>]
  ./scripts/api-token.sh list [--local|--remote] [-c <config>]
  ./scripts/api-token.sh revoke <token_id_or_name> [--local|--remote] [-c <config>]

Options:
  --remote       Operate on the remote D1 database (default)
  --local        Operate on the local dev D1 database
  -c, --config   Path to Wrangler config file (defaults to wrangler.local.jsonc if present)
EOF
  exit 1
}

if [ $# -lt 1 ]; then
  usage
fi

CMD="$1"
shift

TARGET_FLAG="--remote"
CONFIG_PATH="${DEFAULT_CONFIG}"
TOKEN_NAME=""
REVOKE_TARGET=""

while [ $# -gt 0 ]; do
  case "$1" in
    --name)
      [ $# -ge 2 ] || usage
      TOKEN_NAME="$2"
      shift 2
      ;;
    --local)
      TARGET_FLAG="--local"
      shift
      ;;
    --remote)
      TARGET_FLAG="--remote"
      shift
      ;;
    -c|--config)
      [ $# -ge 2 ] || usage
      CONFIG_PATH="$2"
      shift 2
      ;;
    -h|--help)
      usage
      ;;
    *)
      if [ "${CMD}" = "revoke" ] && [ -z "${REVOKE_TARGET}" ]; then
        REVOKE_TARGET="$1"
        shift
      else
        echo "Unknown argument: $1" >&2
        usage
      fi
      ;;
  esac
done

sql_escape() {
  node -e 'process.stdout.write(process.argv[1].replace(/\x27/g, "\x27\x27"))' "$1"
}

case "${CMD}" in
  create)
    TOKEN_NAME="$(node -e 'process.stdout.write(process.argv[1].trim())' "${TOKEN_NAME}")"
    if [ -z "${TOKEN_NAME}" ]; then
      echo "ERROR: --name is required for create." >&2
      usage
    fi

    # Generate raw token locally, derive domain-separated SHA-256 hash, and pass ONLY hash to D1.
    GEN_JSON="$(node -e '
const crypto = require("crypto");
const tokenId = "tok_" + crypto.randomBytes(8).toString("hex");
const rawToken = "sm_" + crypto.randomBytes(32).toString("base64url");
const tokenHash = crypto.createHash("sha256")
  .update("secretmessage:v1:api_token:")
  .update(rawToken)
  .digest("hex");
const tokenPrefix = rawToken.slice(0, 11);
const now = Math.floor(Date.now() / 1000);
process.stdout.write(JSON.stringify({ tokenId, rawToken, tokenHash, tokenPrefix, now }));
')"
    TOKEN_ID="$(printf '%s' "${GEN_JSON}" | node -e 'process.stdout.write(JSON.parse(require("fs").readFileSync(0,"utf8")).tokenId)')"
    RAW_TOKEN="$(printf '%s' "${GEN_JSON}" | node -e 'process.stdout.write(JSON.parse(require("fs").readFileSync(0,"utf8")).rawToken)')"
    TOKEN_HASH="$(printf '%s' "${GEN_JSON}" | node -e 'process.stdout.write(JSON.parse(require("fs").readFileSync(0,"utf8")).tokenHash)')"
    TOKEN_PREFIX="$(printf '%s' "${GEN_JSON}" | node -e 'process.stdout.write(JSON.parse(require("fs").readFileSync(0,"utf8")).tokenPrefix)')"
    CREATED_AT="$(printf '%s' "${GEN_JSON}" | node -e 'process.stdout.write(String(JSON.parse(require("fs").readFileSync(0,"utf8")).now))')"
    ESC_NAME="$(sql_escape "${TOKEN_NAME}")"

    SQL="INSERT INTO api_tokens (token_id, name, token_hash, token_prefix, created_at) VALUES ('${TOKEN_ID}', '${ESC_NAME}', '${TOKEN_HASH}', '${TOKEN_PREFIX}', ${CREATED_AT});"
    ${WRANGLER} d1 execute DB "${TARGET_FLAG}" -c "${CONFIG_PATH}" --command "${SQL}" >/dev/null

    echo "Created API token (save this now — it will NOT be shown again):"
    echo "  token_id: ${TOKEN_ID}"
    echo "  name:     ${TOKEN_NAME}"
    echo "  prefix:   ${TOKEN_PREFIX}..."
    echo "  token:    ${RAW_TOKEN}"
    ;;

  list)
    SQL="SELECT token_id, name, token_prefix, created_at, last_used_at, revoked_at FROM api_tokens ORDER BY created_at DESC;"
    RAW_OUT="$(${WRANGLER} d1 execute DB "${TARGET_FLAG}" -c "${CONFIG_PATH}" --json --command "${SQL}")"
    printf '%s' "${RAW_OUT}" | node -e '
const fs = require("fs");
const raw = fs.readFileSync(0, "utf8");
const data = JSON.parse(raw);
const rows = Array.isArray(data) && data[0] && Array.isArray(data[0].results) ? data[0].results : [];
if (rows.length === 0) {
  console.log("No API tokens found.");
  process.exit(0);
}
const fmtTs = (ts) => (ts === null || ts === undefined) ? "-" : new Date(Number(ts) * 1000).toISOString().replace("T", " ").slice(0, 19) + "Z";
const table = rows.map((r) => ({
  id: r.token_id,
  name: r.name,
  prefix: r.token_prefix + "...",
  status: r.revoked_at ? "REVOKED" : "ACTIVE",
  created: fmtTs(r.created_at),
  lastUsed: fmtTs(r.last_used_at),
}));
const w = (k, label) => Math.max(label.length, ...table.map((t) => String(t[k]).length));
const cw = {
  id: w("id", "TOKEN_ID"),
  name: w("name", "NAME"),
  prefix: w("prefix", "PREFIX"),
  status: w("status", "STATUS"),
  created: w("created", "CREATED"),
  lastUsed: w("lastUsed", "LAST_USED"),
};
const line = (o) => [
  String(o.id).padEnd(cw.id),
  String(o.name).padEnd(cw.name),
  String(o.prefix).padEnd(cw.prefix),
  String(o.status).padEnd(cw.status),
  String(o.created).padEnd(cw.created),
  String(o.lastUsed).padEnd(cw.lastUsed),
].join("  ");
console.log(line({ id: "TOKEN_ID", name: "NAME", prefix: "PREFIX", status: "STATUS", created: "CREATED", lastUsed: "LAST_USED" }));
for (const row of table) console.log(line(row));
'
    ;;

  revoke)
    if [ -z "${REVOKE_TARGET}" ]; then
      echo "ERROR: provide a token_id or unique active token name to revoke." >&2
      usage
    fi
    ESC_TARGET="$(sql_escape "${REVOKE_TARGET}")"
    FIND_SQL="SELECT token_id, name, revoked_at FROM api_tokens WHERE token_id = '${ESC_TARGET}' OR (name = '${ESC_TARGET}' AND revoked_at IS NULL);"
    RAW_OUT="$(${WRANGLER} d1 execute DB "${TARGET_FLAG}" -c "${CONFIG_PATH}" --json --command "${FIND_SQL}")"

    MATCH_ID="$(printf '%s' "${RAW_OUT}" | node -e '
const fs = require("fs");
const target = process.argv[1];
const data = JSON.parse(fs.readFileSync(0, "utf8"));
const rows = Array.isArray(data) && data[0] && Array.isArray(data[0].results) ? data[0].results : [];
const exactId = rows.find((r) => r.token_id === target);
if (exactId) {
  if (exactId.revoked_at) {
    console.error(`Token ${exactId.token_id} (${exactId.name}) is already revoked.`);
    process.exit(2);
  }
  process.stdout.write(exactId.token_id);
  process.exit(0);
}
if (rows.length === 0) {
  console.error(`No active API token found matching "${target}".`);
  process.exit(3);
}
if (rows.length > 1) {
  console.error(`Multiple active tokens share name "${target}". Re-run with an exact token_id:`);
  for (const r of rows) console.error(`  ${r.token_id}  ${r.name}`);
  process.exit(4);
}
process.stdout.write(rows[0].token_id);
' "${REVOKE_TARGET}")"

    REVOKED_AT="$(node -e 'process.stdout.write(String(Math.floor(Date.now() / 1000)))')"
    UPD_SQL="UPDATE api_tokens SET revoked_at = ${REVOKED_AT} WHERE token_id = '${MATCH_ID}' AND revoked_at IS NULL;"
    ${WRANGLER} d1 execute DB "${TARGET_FLAG}" -c "${CONFIG_PATH}" --command "${UPD_SQL}" >/dev/null
    echo "Revoked API token ${MATCH_ID}."
    ;;

  *)
    echo "Unknown subcommand: ${CMD}" >&2
    usage
    ;;
esac
