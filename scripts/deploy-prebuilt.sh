#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
UPSTREAM_REPO="${UPSTREAM_REPO:-neufeldtech/secretmessage-hosted}"
ASSET_NAME="secretmessage-wasm.tar.gz"
VERSION=""
EXPLICIT_CONFIG=""

usage() {
  cat >&2 <<'EOF'
Usage:
  ./scripts/deploy-prebuilt.sh [--version vX.Y.Z] [--repo owner/name] [-c CONFIG_PATH]

Options:
  --version     Deploy a specific release tag (default: latest)
  --repo        GitHub repo hosting prebuilt releases (default: neufeldtech/secretmessage-hosted)
  -c, --config  Wrangler config file to deploy (defaults to wrangler.local.jsonc if present)
  -h, --help    Show this help message
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --version)
      [ $# -ge 2 ] || { usage; exit 1; }
      VERSION="$2"; shift 2 ;;
    --repo)
      [ $# -ge 2 ] || { usage; exit 1; }
      UPSTREAM_REPO="$2"; shift 2 ;;
    -c|--config)
      [ $# -ge 2 ] || { usage; exit 1; }
      EXPLICIT_CONFIG="$2"; shift 2 ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      echo "Unknown argument: $1" >&2
      usage
      exit 1 ;;
  esac
done

LOCAL_CONFIG="${REPO_ROOT}/wrangler.local.jsonc"
if [ -n "${EXPLICIT_CONFIG}" ]; then
  case "${EXPLICIT_CONFIG}" in
    /*) LOCAL_CONFIG="${EXPLICIT_CONFIG}" ;;
    *) LOCAL_CONFIG="${REPO_ROOT}/${EXPLICIT_CONFIG}" ;;
  esac
  if [ ! -f "${LOCAL_CONFIG}" ]; then
    echo "ERROR: Config file not found: ${EXPLICIT_CONFIG}" >&2
    exit 1
  fi
fi

cd "${REPO_ROOT}"

WRANGLER_BIN="${REPO_ROOT}/node_modules/.bin/wrangler"
if [ -x "${WRANGLER_BIN}" ]; then
  WRANGLER_CMD=("${WRANGLER_BIN}")
else
  WRANGLER_CMD=(npx --yes wrangler@^4)
fi

if [ -n "${VERSION}" ]; then
  RELEASE_BASE="https://github.com/${UPSTREAM_REPO}/releases/download/${VERSION}"
else
  RELEASE_BASE="https://github.com/${UPSTREAM_REPO}/releases/latest/download"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

echo "==> Downloading ${ASSET_NAME} from ${RELEASE_BASE}..."
curl -fsSL --proto '=https' --tlsv1.2 -o "${TMP_DIR}/${ASSET_NAME}" "${RELEASE_BASE}/${ASSET_NAME}"
curl -fsSL --proto '=https' --tlsv1.2 -o "${TMP_DIR}/${ASSET_NAME}.sha256" "${RELEASE_BASE}/${ASSET_NAME}.sha256"

echo "==> Verifying SHA-256 checksum..."
(
  cd "${TMP_DIR}"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c "${ASSET_NAME}.sha256"
  else
    shasum -a 256 -c "${ASSET_NAME}.sha256"
  fi
)

if [ "${SKIP_ATTESTATION:-0}" != "1" ]; then
  if command -v gh >/dev/null 2>&1; then
    echo "==> Verifying GitHub artifact attestation..."
    if ! gh attestation verify "${TMP_DIR}/${ASSET_NAME}" --repo "${UPSTREAM_REPO}"; then
      echo "ERROR: GitHub artifact attestation verification failed. Set SKIP_ATTESTATION=1 only if intentionally deploying an unattested release." >&2
      exit 1
    fi
  else
    echo "==> WARN: 'gh' CLI not found; skipping GitHub artifact attestation verification (SHA-256 checksum verified)." >&2
  fi
fi

echo "==> Extracting prebuilt bundle into build/..."
if tar -tzf "${TMP_DIR}/${ASSET_NAME}" | grep -Eq '(^/|(^|/)\.\.(/|$))'; then
  echo "ERROR: Archive contains unsafe paths." >&2
  exit 1
fi
tar -xzf "${TMP_DIR}/${ASSET_NAME}" -C "${TMP_DIR}"
if [ ! -d "${TMP_DIR}/build" ] || [ -L "${TMP_DIR}/build" ] || [ -n "$(find "${TMP_DIR}/build" -type l -print -quit)" ]; then
  echo "ERROR: Extracted build/ directory is missing or contains symlinks." >&2
  exit 1
fi
rm -rf "${REPO_ROOT}/build"
cp -R "${TMP_DIR}/build" "${REPO_ROOT}/build"

if [ -d "${TMP_DIR}/migrations" ] && [ ! -L "${TMP_DIR}/migrations" ]; then
  if [ -n "$(find "${TMP_DIR}/migrations" -type l -print -quit)" ]; then
    echo "ERROR: Extracted migrations/ directory contains symlinks." >&2
    exit 1
  fi
  mkdir -p "${REPO_ROOT}/migrations"
  for mig in "${TMP_DIR}/migrations"/*.sql; do
    [ -f "${mig}" ] || continue
    cp "${mig}" "${REPO_ROOT}/migrations/$(basename "${mig}")"
  done
fi

# Use the selected local config without its `build` block when present so we keep
# the user's database_id, Worker name, and vars without triggering Rust compilation.
DEPLOY_CONFIG="${REPO_ROOT}/wrangler.prebuilt.jsonc"
if [ -f "${LOCAL_CONFIG}" ]; then
  DEPLOY_CONFIG="${TMP_DIR}/wrangler.prebuilt.local.jsonc"
  node -e '
  const fs = require("fs");
  const [src, dst] = process.argv.slice(1);
  const raw = fs.readFileSync(src, "utf8");
  const cfg = JSON.parse(raw);
  delete cfg.build;
  fs.writeFileSync(dst, JSON.stringify(cfg, null, 2) + "\n");
  ' "${LOCAL_CONFIG}" "${DEPLOY_CONFIG}"
fi

echo "==> Applying D1 migrations..."
"${WRANGLER_CMD[@]}" d1 migrations apply DB --remote -c "${DEPLOY_CONFIG}"

echo "==> Deploying prebuilt Worker..."
"${WRANGLER_CMD[@]}" deploy -c "${DEPLOY_CONFIG}"

echo "==> Prebuilt deployment complete (zero local Rust required)."
