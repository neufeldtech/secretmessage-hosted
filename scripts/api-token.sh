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
Usage:
  ./scripts/api-token.sh create --name "<Vendor Name>" [--expires-in-days <1-3650>] [--modes <csv>] [--targets <csv>] [--local|--remote] [-c <config>]
  ./scripts/api-token.sh list [--local|--remote] [-c <config>]
  ./scripts/api-token.sh revoke <token_id_or_name> [--local|--remote] [-c <config>]

Options:
  --expires-in-days  Optional token lifetime in days (1 to 3650; omit for no expiry)
  --modes            Optional comma-separated subset of: channel,user,email,link
  --targets          Optional comma-separated Slack channel IDs/names, user IDs, or emails (max 50)
  --remote           Operate on the remote D1 database (default)
  --local            Operate on the local dev D1 database
  -c, --config       Path to Wrangler config file (defaults to wrangler.local.jsonc if present)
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
EXPIRES_IN_DAYS=""
ALLOWED_MODES=""
ALLOWED_TARGETS=""
REVOKE_TARGET=""

while [ $# -gt 0 ]; do
  case "$1" in
    --name)
      [ $# -ge 2 ] || usage
      TOKEN_NAME="$2"
      shift 2
      ;;
    --expires-in-days)
      [ $# -ge 2 ] || usage
      EXPIRES_IN_DAYS="$2"
      shift 2
      ;;
    --modes)
      [ $# -ge 2 ] || usage
      ALLOWED_MODES="$2"
      shift 2
      ;;
    --targets)
      [ $# -ge 2 ] || usage
      ALLOWED_TARGETS="$2"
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
    TOKEN_NAME="$(node -e '
const name = process.argv[1].trim();
const count = Array.from(name).length;
if (count < 1 || count > 80 || /[\x00-\x1f\x7f]/.test(name)) {
  console.error("ERROR: --name must be 1 to 80 characters and contain no control characters.");
  process.exit(1);
}
process.stdout.write(name);
' "${TOKEN_NAME}")"

    # Generate raw token locally, validate optional expiry/scoping, derive domain-separated SHA-256 hash,
    # and pass ONLY hash + metadata to D1.
    GEN_JSON="$(node -e '
const crypto = require("crypto");
const [rawDays, rawModes, rawTargets] = process.argv.slice(1);
const now = Math.floor(Date.now() / 1000);

let expiresAt = null;
if (rawDays !== "") {
  if (!/^\d+$/.test(rawDays)) {
    console.error("ERROR: --expires-in-days must be an integer between 1 and 3650.");
    process.exit(1);
  }
  const days = Number(rawDays);
  if (days < 1 || days > 3650) {
    console.error("ERROR: --expires-in-days must be between 1 and 3650.");
    process.exit(1);
  }
  expiresAt = now + days * 86400;
}

const VALID_MODES = new Set(["channel", "user", "email", "link"]);
let allowedModes = null;
if (rawModes !== "") {
  const modes = new Set();
  for (const part of rawModes.split(",")) {
    const item = part.trim().toLowerCase();
    if (!item) continue;
    if (!VALID_MODES.has(item)) {
      console.error(`ERROR: invalid mode "${item}". Use a comma-separated subset of: channel,user,email,link.`);
      process.exit(1);
    }
    modes.add(item);
  }
  if (modes.size > 0) allowedModes = [...modes].sort().join(",");
}

const isSlackId = (val, prefixes) =>
  val.length >= 9 && val.length <= 20 && prefixes.includes(val[0]) && /^[A-Z0-9]+$/.test(val);
const isValidEmail = (val) => {
  if (val.length > 254 || /[\s\x00-\x1f\x7f]/.test(val)) return false;
  const parts = val.split("@");
  if (parts.length !== 2) return false;
  const [local, domain] = parts;
  return local.length > 0 && domain.length > 0 && domain.includes(".") && !domain.startsWith(".") && !domain.endsWith(".");
};
const normalizeChannelTarget = (val) => {
  if (isSlackId(val, ["C", "G"])) return val;
  const name = val.startsWith("#") ? val.slice(1) : val;
  if (name.length < 1 || name.length > 80) return null;
  if (!/^[a-z0-9_-]+$/.test(name)) return null;
  return `#${name}`;
};

let allowedTargets = null;
if (rawTargets !== "") {
  const targets = new Set();
  for (const part of rawTargets.split(/[,\n\r]/)) {
    const item = part.trim();
    if (!item) continue;
    let normalized = null;
    if (isSlackId(item, ["C", "G"]) || isSlackId(item, ["U", "W"])) {
      normalized = item;
    } else if (isValidEmail(item)) {
      normalized = item.toLowerCase();
    } else {
      normalized = normalizeChannelTarget(item);
    }
    if (!normalized) {
      console.error(`ERROR: invalid target "${item}". Use Slack channel ID (C/G...), channel name (#name), user ID (U/W...), or email.`);
      process.exit(1);
    }
    targets.add(normalized);
    if (targets.size > 50) {
      console.error("ERROR: --targets supports at most 50 unique entries.");
      process.exit(1);
    }
  }
  if (targets.size > 0) allowedTargets = [...targets].sort().join(",");
}

if (allowedModes === "link" && allowedTargets !== null) {
  console.error("ERROR: --targets cannot be combined with --modes link.");
  process.exit(1);
}

const tokenId = "tok_" + crypto.randomBytes(8).toString("hex");
const rawToken = "sm_" + crypto.randomBytes(32).toString("base64url");
const tokenHash = crypto.createHash("sha256")
  .update("secretmessage:v1:api_token:")
  .update(rawToken)
  .digest("hex");
const tokenPrefix = rawToken.slice(0, 11);
process.stdout.write(JSON.stringify({ tokenId, rawToken, tokenHash, tokenPrefix, now, expiresAt, allowedModes, allowedTargets }));
' "${EXPIRES_IN_DAYS}" "${ALLOWED_MODES}" "${ALLOWED_TARGETS}")"

    TOKEN_ID="$(printf '%s' "${GEN_JSON}" | node -e 'process.stdout.write(JSON.parse(require("fs").readFileSync(0,"utf8")).tokenId)')"
    RAW_TOKEN="$(printf '%s' "${GEN_JSON}" | node -e 'process.stdout.write(JSON.parse(require("fs").readFileSync(0,"utf8")).rawToken)')"
    TOKEN_HASH="$(printf '%s' "${GEN_JSON}" | node -e 'process.stdout.write(JSON.parse(require("fs").readFileSync(0,"utf8")).tokenHash)')"
    TOKEN_PREFIX="$(printf '%s' "${GEN_JSON}" | node -e 'process.stdout.write(JSON.parse(require("fs").readFileSync(0,"utf8")).tokenPrefix)')"
    CREATED_AT="$(printf '%s' "${GEN_JSON}" | node -e 'process.stdout.write(String(JSON.parse(require("fs").readFileSync(0,"utf8")).now))')"
    EXPIRES_AT_SQL="$(printf '%s' "${GEN_JSON}" | node -e 'const v = JSON.parse(require("fs").readFileSync(0,"utf8")).expiresAt; process.stdout.write(v === null ? "NULL" : String(v))')"
    MODES_VAL="$(printf '%s' "${GEN_JSON}" | node -e 'const v = JSON.parse(require("fs").readFileSync(0,"utf8")).allowedModes; process.stdout.write(v === null ? "" : v)')"
    TARGETS_VAL="$(printf '%s' "${GEN_JSON}" | node -e 'const v = JSON.parse(require("fs").readFileSync(0,"utf8")).allowedTargets; process.stdout.write(v === null ? "" : v)')"
    ESC_NAME="$(sql_escape "${TOKEN_NAME}")"
    if [ -n "${MODES_VAL}" ]; then
      MODES_SQL="'${MODES_VAL}'"
    else
      MODES_SQL="NULL"
    fi
    if [ -n "${TARGETS_VAL}" ]; then
      ESC_TARGETS="$(sql_escape "${TARGETS_VAL}")"
      TARGETS_SQL="'${ESC_TARGETS}'"
    else
      TARGETS_SQL="NULL"
    fi

    SQL="INSERT INTO api_tokens (token_id, name, token_hash, token_prefix, created_at, expires_at, allowed_modes, allowed_targets) VALUES ('${TOKEN_ID}', '${ESC_NAME}', '${TOKEN_HASH}', '${TOKEN_PREFIX}', ${CREATED_AT}, ${EXPIRES_AT_SQL}, ${MODES_SQL}, ${TARGETS_SQL});"
    "${WRANGLER_CMD[@]}" d1 execute DB "${TARGET_FLAG}" -c "${CONFIG_PATH}" --command "${SQL}" >/dev/null

    echo "Created API token (save this now — it will NOT be shown again):"
    echo "  token_id: ${TOKEN_ID}"
    echo "  name:     ${TOKEN_NAME}"
    echo "  prefix:   ${TOKEN_PREFIX}..."
    if [ "${EXPIRES_AT_SQL}" != "NULL" ]; then
      EXPIRES_FMT="$(node -e 'process.stdout.write(new Date(Number(process.argv[1]) * 1000).toISOString().replace("T", " ").slice(0, 19) + "Z")' "${EXPIRES_AT_SQL}")"
      echo "  expires:  ${EXPIRES_FMT}"
    fi
    if [ -n "${MODES_VAL}" ] || [ -n "${TARGETS_VAL}" ]; then
      SCOPE_PARTS=""
      if [ -n "${MODES_VAL}" ]; then
        SCOPE_PARTS="modes=${MODES_VAL}"
      fi
      if [ -n "${TARGETS_VAL}" ]; then
        if [ -n "${SCOPE_PARTS}" ]; then
          SCOPE_PARTS="${SCOPE_PARTS}, "
        fi
        SCOPE_PARTS="${SCOPE_PARTS}targets=${TARGETS_VAL}"
      fi
      echo "  scope:    ${SCOPE_PARTS}"
    fi
    echo "  token:    ${RAW_TOKEN}"
    ;;

  list)
    SQL="SELECT token_id, name, token_prefix, created_at, last_used_at, revoked_at, expires_at, allowed_modes, allowed_targets FROM api_tokens ORDER BY created_at DESC;"
    RAW_OUT="$("${WRANGLER_CMD[@]}" d1 execute DB "${TARGET_FLAG}" -c "${CONFIG_PATH}" --json --command "${SQL}")"
    printf '%s' "${RAW_OUT}" | node -e '
const fs = require("fs");
const raw = fs.readFileSync(0, "utf8");
const data = JSON.parse(raw);
const rows = Array.isArray(data) && data[0] && Array.isArray(data[0].results) ? data[0].results : [];
if (rows.length === 0) {
  console.log("No API tokens found.");
  process.exit(0);
}
const now = Math.floor(Date.now() / 1000);
const fmtTs = (ts) => (ts === null || ts === undefined) ? "-" : new Date(Number(ts) * 1000).toISOString().replace("T", " ").slice(0, 19) + "Z";
const fmtScope = (modes, targets) => {
  const parts = [];
  if (modes) parts.push("modes:" + modes);
  if (targets) {
    const list = targets.split(",").filter(Boolean);
    const preview = list.slice(0, 2).join(",");
    parts.push("targets:" + preview + (list.length > 2 ? `(+${list.length - 2})` : ""));
  }
  return parts.length ? parts.join(" ") : "all";
};
const table = rows.map((r) => {
  const isExpired = !r.revoked_at && r.expires_at !== null && r.expires_at !== undefined && Number(r.expires_at) <= now;
  return {
    id: r.token_id,
    name: r.name,
    prefix: r.token_prefix + "...",
    status: r.revoked_at ? "REVOKED" : (isExpired ? "EXPIRED" : "ACTIVE"),
    created: fmtTs(r.created_at),
    expires: fmtTs(r.expires_at),
    lastUsed: fmtTs(r.last_used_at),
    scope: fmtScope(r.allowed_modes, r.allowed_targets),
  };
});
const w = (k, label) => Math.max(label.length, ...table.map((t) => String(t[k]).length));
const cw = {
  id: w("id", "TOKEN_ID"),
  name: w("name", "NAME"),
  prefix: w("prefix", "PREFIX"),
  status: w("status", "STATUS"),
  created: w("created", "CREATED"),
  expires: w("expires", "EXPIRES"),
  lastUsed: w("lastUsed", "LAST_USED"),
  scope: w("scope", "SCOPE"),
};
const line = (o) => [
  String(o.id).padEnd(cw.id),
  String(o.name).padEnd(cw.name),
  String(o.prefix).padEnd(cw.prefix),
  String(o.status).padEnd(cw.status),
  String(o.created).padEnd(cw.created),
  String(o.expires).padEnd(cw.expires),
  String(o.lastUsed).padEnd(cw.lastUsed),
  String(o.scope).padEnd(cw.scope),
].join("  ");
console.log(line({ id: "TOKEN_ID", name: "NAME", prefix: "PREFIX", status: "STATUS", created: "CREATED", expires: "EXPIRES", lastUsed: "LAST_USED", scope: "SCOPE" }));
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
    RAW_OUT="$("${WRANGLER_CMD[@]}" d1 execute DB "${TARGET_FLAG}" -c "${CONFIG_PATH}" --json --command "${FIND_SQL}")"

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

    if ! [[ "${MATCH_ID}" =~ ^tok_[A-Za-z0-9_-]{1,60}$ ]]; then
      echo "ERROR: Unexpected token_id format returned from D1: ${MATCH_ID}" >&2
      exit 1
    fi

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
