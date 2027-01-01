---
name: secretmessage-features
description: Keep FEATURES.md (the consolidated "what Secret Message can do" list in the repo root) in sync with the repository. Run this WHENEVER you add, change, or remove a user-visible capability — Slack UI/modal/App Home changes, web endpoints, REST API behavior or limits, security/config vars, CLI scripts, migrations, or deployment/upgrade flows. Also run it from skills/release-secretmessage/SKILL.md in `audit` mode before tagging a release to catch anything that slipped and bump the "as of version" header.
user-invocable: true
---

# Keeping `FEATURES.md` honest

`FEATURES.md` is the single page that answers "what can Secret Message (Self-Hosted) do
*right now*". It is maintained by hand rather than generated, so it drifts unless every
user-visible change is folded into it. It describes **what is implemented in the code**,
not plans, and it is a **current-state** document: no history, no "now", no "previously",
and no version numbers or dates per item.

**Trigger:** you add, change, or remove any user-visible or operator-visible behavior.
- **Added** → add a new bullet or extend an existing bullet.
- **Changed** → rewrite the bullet describing the old behavior so it reflects the new
  behavior (including changed limits, labels, endpoints, flags, or defaults).
- **Removed** → delete every mention (search the whole file for cross-references).
- **Fixed** → update only if the fix changes a stated capability or limit. Pure bug
  fixes, refactors, performance tweaks, and internals need no edit.

**Argument** (optional): a feature name, a commit/PR summary, or `audit` (reconcile
everything since the version in the header — used by `release-secretmessage`). With no
argument, update for the change just made in the current session.

## 1. Find where it belongs

Read the `Contents` list at the top of `FEATURES.md` and choose the section by what the
user or operator sees, not by which crate you edited:

| Change | Section |
| --- | --- |
| `/secret` command, modal fields, inline mode, char limits, envelopes, ephemeral reveal | Slack secret messaging |
| `/s` reveal page, `/api/s/*`, `#fragment` handling, DM-on-open alerts, link revocation | External one-time web links (/s) |
| App Home tab, `POST /events`, personal defaults, active link list, admin Doctor panel | Slack App Home and personal settings |
| `POST`/`DELETE /api/v1/secrets`, JSON coercion, token scoping, API Usage modal | Inbound REST API |
| Encryption, key rotation, signing, HMAC/SSRF, admin auth, rate limits, CSP/CSRF | Security and cryptography |
| Install paths, `/setup`, `/upgrade`, OAuth v2, Manifest Sync, `/health`, `/` | Deployment, setup, and upgrades |
| D1 schema/migrations, Cron sweep, `scripts/*`, GitHub Actions, Free Plan fit, license | Operations, CLI tools, and platform |

Before editing, `grep -n` `FEATURES.md` for the feature name and key words — it is often
an extension of an existing bullet. **Extend the existing bullet rather than adding a
duplicate.** If a genuinely new top-level area appears, add a `##` heading *and* its
`Contents` link (anchor = lowercase GitHub slug of the heading).

## 2. Write it in the file's voice

Match the surrounding bullets:
- One bullet per capability; **bold** the lead-in phrase, followed by a colon and what it
  does.
- Present tense, plain English, exact user-facing labels and identifiers (button text,
  slash commands, routes, env var names, script paths, CLI flags).
- Concrete over vague: exact limits, presets, counts, and defaults (e.g., `3,000
  characters`, `10,000 characters`, `4h`/`1d`/`7d`/`14d`/`30d`, `60 req / 60s`).
- Condensed: state the capability without rationale, changelog phrasing, or internal Rust
  struct/function names (file paths belong only in Deployment / Operations where useful).
- Hard-wrap prose at ~90 columns to match the rest of the file.

## 3. Verify against the code

Never copy a limit, flag, or label from memory or commit messages. Verify every claim
against the source:
- `crates/core/src/` (validation bounds, JSON parsing, crypto constants, Slack UI labels)
- `crates/worker/src/` (routes, rate-limit bindings, headers, config vars, D1 queries)
- `scripts/` (CLI flags and defaults)
- `migrations/` (tables and latest migration filename)
- `wrangler.jsonc` / `wrangler.prebuilt.jsonc` (bindings, crons, defaults)
- `.github/workflows/` (CI, release, and deploy jobs)

If behavior is optional or requires extra config vars (e.g., OAuth v2 or Manifest
Auto-Sync), say so clearly instead of presenting it as enabled by default.

## 4. `audit` mode (from `release-secretmessage`)

1. Read the version `X.Y.Z` in `FEATURES.md`'s header (`as of version **X.Y.Z**`).
2. Inspect all commits and changes since that tag:
   ```bash
   git log "vX.Y.Z..HEAD" --oneline --stat
   ```
   (Plus any uncommitted changes being prepared for the release.)
3. For every user-visible or operator-visible addition, behavior change, removal, or
   limit/endpoint update, check `FEATURES.md` and update anything missing or stale per
   sections 1–3.
4. Bump the header line to the version being released (keeping `(plus changes in
   development on \`main\`)`).
5. Report what you added or changed in `FEATURES.md` and what you deliberately skipped
   (e.g., pure refactors, internal bug fixes).

## 5. Finish

- Re-read the edited section(s) for duplicates, contradictions, or stale limits.
- Confirm every `Contents` anchor matches a `##` heading in `FEATURES.md`.
- Commit `FEATURES.md` together with the feature change (or the release commit in
  `audit` mode); do not create a separate commit unless requested.

## Don't

- Don't paste commit messages verbatim, and don't add dates or version tags to individual
  bullets.
- Don't describe planned, unmerged, or disabled-by-default work as active by default.
- Don't reorganize or restyle sections you were not asked to touch.
