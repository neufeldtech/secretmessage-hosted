#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
UPSTREAM_URL="${UPSTREAM_URL:-https://github.com/neufeldtech/secretmessage-hosted.git}"

cd "${REPO_ROOT}"

if ! git remote get-url upstream >/dev/null 2>&1; then
  echo "==> Adding upstream remote: ${UPSTREAM_URL}"
  git remote add upstream "${UPSTREAM_URL}"
fi

echo "==> Fetching upstream/main..."
git fetch upstream main

echo "==> Merging upstream/main into current branch..."
git merge --no-edit upstream/main

echo "==> Merge complete!"
echo "    Next steps:"
echo "      git push"
echo "      npm run deploy   # or ./scripts/deploy-prebuilt.sh"
