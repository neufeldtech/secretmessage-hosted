---
name: release-secretmessage
description: Cut, verify, and publish a versioned release of secretmessage-hosted (bumping versions, tagging v*, triggering the prebuilt WASM GitHub Release workflow, and troubleshooting failed releases). Use when the maintainer asks to cut a release, tag a version, or publish a prebuilt WASM bundle.
---

# Release Secret Message (`secretmessage-hosted`)

Follow this checklist in order whenever cutting a release for `neufeldtech/secretmessage-hosted`.

## 1. Preflight Checks

Confirm you are on a clean, up-to-date `main` branch and CI is green:

```bash
git status --short                      # Must be empty
git checkout main && git pull --ff-only origin main
gh run list --workflow ci.yml --branch main --limit 3
```

If `ci.yml` is failing or red on `main`, stop and fix CI before releasing.

## 2. Determine Version (`X.Y.Z`)

Inspect the latest tag and commits since that tag:

```bash
LAST_TAG="$(git describe --tags --abbrev=0 2>/dev/null || echo none)"
echo "Last tag: ${LAST_TAG}"
if [ "${LAST_TAG}" = "none" ]; then
  git log --oneline
else
  git log "${LAST_TAG}..HEAD" --oneline
fi
```

- If `LAST_TAG` is `none` and `Cargo.toml` is already `0.1.0`, propose `v0.1.0`.
- Otherwise, pick the next SemVer bump (`patch` for fixes/docs, `minor` for backwards-compatible features, `major` for breaking changes or incompatible D1/crypto changes).
- Confirm the target version `X.Y.Z` with the user if they did not explicitly specify one.

## 3. Sync Version Files (Skip if Already Set to `X.Y.Z`)

Keep these files in lockstep so `/health`'s `APP_VERSION` always matches the GitHub Release tag (enforced by `.github/workflows/release.yml`):

1. Update `[workspace.package].version = "X.Y.Z"` in `Cargo.toml`.
2. Update `"version": "X.Y.Z"` in `package.json`.
3. Refresh lockfiles:
   ```bash
   npm install --package-lock-only
   cargo test   # refreshes Cargo.lock and runs core tests
   ```
4. Verify both files match `X.Y.Z`:
   ```bash
   VERSION="X.Y.Z"
   CARGO_VER="$(awk '/^\[workspace\.package\]/{f=1;next} /^\[/{f=0} f && /^version *=/{gsub(/[" ]/,"",$3); print $3; exit}' Cargo.toml)"
   PKG_VER="$(node -p "require('./package.json').version")"
   test "${CARGO_VER}" = "${VERSION}" && test "${PKG_VER}" = "${VERSION}"
   ```

## 4. Audit `FEATURES.md`

Run [skills/secretmessage-features/SKILL.md](../secretmessage-features/SKILL.md) in `audit` mode:

- Inspect `git log "v<HEADER_VERSION>..HEAD" --oneline --stat` and reconcile any missing, changed, or removed capabilities in `FEATURES.md` against the code.
- Bump the `as of version **X.Y.Z**` header in `FEATURES.md` to match the release version.

## 5. Run Local Verification Gates

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test
./scripts/build.sh
./node_modules/.bin/wrangler deploy --dry-run
./node_modules/.bin/wrangler deploy --dry-run -c wrangler.prebuilt.jsonc
```

## 6. Commit, Tag, and Push

```bash
VERSION="X.Y.Z"
TAG="v${VERSION}"

# Include FEATURES.md if modified by the audit step:
git add Cargo.toml Cargo.lock package.json package-lock.json
git add FEATURES.md  # if changed
git commit -m "chore(release): ${TAG}"

git tag -a "${TAG}" -m "Release ${TAG}"
git push origin main
git push origin "${TAG}"
```

*(Never commit `build/`, `.dev.vars`, or `wrangler.local.jsonc`.)*

## 7. Watch & Verify the Release Workflow

```bash
gh run list --workflow release.yml --limit 3
gh run watch <RUN_ID> --exit-status
gh release view "vX.Y.Z" --json tagName,url,assets
```

Confirm **both** assets are attached to the published release:
- `secretmessage-wasm.tar.gz`
- `secretmessage-wasm.tar.gz.sha256`

## 8. Recovery Rules

- **Never re-tag an already published release.** Cut a new patch release (`vX.Y.(Z+1)`) instead so checksums and user installs stay immutable.
- **If `release.yml` failed *before* publishing a GitHub Release:** fix the issue on `main`, remove the failed tag locally and remotely, then re-tag on the fixed commit:
  ```bash
  git tag -d "vX.Y.Z"
  git push origin ":refs/tags/vX.Y.Z"
  # After fixing and pushing to main:
  git tag -a "vX.Y.Z" -m "Release vX.Y.Z"
  git push origin "vX.Y.Z"
  ```

## 9. Optional Post-Release Check

Once published, you can test installing or upgrading from the prebuilt artifact (requires an authenticated Cloudflare account and `wrangler.local.jsonc`):

```bash
./scripts/deploy-prebuilt.sh --version vX.Y.Z
```
