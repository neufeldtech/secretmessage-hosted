#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORKER_DIR="${REPO_ROOT}/crates/worker"
OUT_DIR="${REPO_ROOT}/build"
WORKER_BUILD_VERSION="0.10.0"

# Ensure Rust is installed (Cloudflare Workers Builds containers start without rustup/cargo).
if ! command -v rustc >/dev/null 2>&1; then
  echo "==> Installing Rust toolchain via rustup..."
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable --profile minimal
  # shellcheck disable=SC1091
  source "${HOME}/.cargo/env"
fi

# Ensure wasm32-unknown-unknown target is available.
if ! rustup target list --installed | grep -qx 'wasm32-unknown-unknown'; then
  echo "==> Adding wasm32-unknown-unknown target..."
  rustup target add wasm32-unknown-unknown
fi

# Ensure pinned worker-build is installed.
CURRENT_WB_VERSION=""
if command -v worker-build >/dev/null 2>&1; then
  CURRENT_WB_VERSION="$(worker-build --version 2>/dev/null | grep -Eo '[0-9]+\.[0-9]+\.[0-9]+' | head -n 1 || true)"
fi
if [ "${CURRENT_WB_VERSION}" != "${WORKER_BUILD_VERSION}" ]; then
  echo "==> Installing worker-build ${WORKER_BUILD_VERSION}..."
  cargo install worker-build --version "${WORKER_BUILD_VERSION}" --locked
fi

echo "==> Building Rust Worker (release)..."
(
  cd "${WORKER_DIR}"
  worker-build --release
)

# Stage output into repo-root build/ so wrangler.jsonc `main: "build/index.js"` resolves cleanly.
rm -rf "${OUT_DIR}"
mkdir -p "${OUT_DIR}"
cp -R "${WORKER_DIR}/build/." "${OUT_DIR}/"

if [ -f "${OUT_DIR}/index_bg.wasm" ]; then
  SIZE_BYTES="$(wc -c < "${OUT_DIR}/index_bg.wasm" | tr -d ' ')"
  echo "==> Built ${OUT_DIR}/index_bg.wasm (${SIZE_BYTES} bytes)"
fi
