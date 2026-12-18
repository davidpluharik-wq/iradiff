#!/usr/bin/env bash
# Publish iradiff 0.1.0 to github.com/davidpluharik-wq/iradiff.
#
# Safe to run twice: each step checks whether it already happened. It never
# force-pushes and never touches any other repository.

set -euo pipefail

cd "$(dirname "$0")"

REPO="davidpluharik-wq/iradiff"
DESCRIPTION="Offline differ and linter for Cisco-style prefix-lists, ACLs and static routes: flags shadowed or duplicate entries and summarizes config changes."
TOPICS='{"names":["network","cisco","acl","prefix-list","routing","diff","security","cli"]}'
TAG="v0.1.0"

say() { printf '\n\033[1m%s\033[0m\n' "$*"; }
ok()  { printf '  ok  %s\n' "$*"; }
skip() { printf '  --  %s\n' "$*"; }

say "Checking local repository"
if [ "$(git branch --show-current)" != "main" ] || [ -n "$(git status --porcelain)" ]; then
  echo "  Publish requires main with all changes committed." >&2
  exit 1
fi
EXPECTED_REMOTE="https://github.com/$REPO.git"
if [ "$(git remote get-url --push origin)" != "$EXPECTED_REMOTE" ]; then
  echo "  Expected origin push URL: $EXPECTED_REMOTE" >&2
  exit 1
fi
if git rev-parse -q --verify "refs/tags/$TAG" >/dev/null; then
  if [ "$(git rev-parse "$TAG^{commit}")" != "$(git rev-parse HEAD)" ]; then
    echo "  $TAG points to a different commit; review the release version before publishing." >&2
    exit 1
  fi
fi

say "Checking authentication"
LOGIN=$(gh api user --jq .login)
if [ "$LOGIN" != "davidpluharik-wq" ]; then
  echo "  Logged in as $LOGIN, expected davidpluharik-wq." >&2
  echo "  Run: gh auth login -h github.com" >&2
  exit 1
fi
ok "authenticated as $LOGIN"

say "Checking the repository exists"
if gh repo view "$REPO" >/dev/null 2>&1; then
  ok "repository exists"
else
  gh repo create "$REPO" --public --description "$DESCRIPTION"
  ok "created public repository $REPO"
fi

say "Pushing main"
git push -u origin main
ok "main pushed"

say "Setting repository metadata"
DESCRIPTION_JSON=${DESCRIPTION//\\/\\\\}
gh api -X PATCH "repos/$REPO" -f description="$DESCRIPTION_JSON" >/dev/null
ok "description set"
gh api -X PUT "repos/$REPO/topics" --input - <<<"$TOPICS" >/dev/null
ok "8 topics set"

say "Tagging $TAG"
if git rev-parse -q --verify "refs/tags/$TAG" >/dev/null; then
  skip "tag $TAG already exists locally"
else
  git tag -a "$TAG" -m "iradiff 0.1.0"
  ok "tagged $TAG"
fi
git push origin "$TAG"
ok "tag pushed"

say "Creating the release"
if gh release view "$TAG" -R "$REPO" >/dev/null 2>&1; then
  skip "release $TAG already exists"
else
  gh release create "$TAG" --verify-tag -R "$REPO" --title "iradiff 0.1.0" --notes-file - <<'NOTES'
First release. Parses a deterministic subset of Cisco IOS-style configs
offline and turns prefix-lists, ACLs and static routes into a canonical
inventory, lint findings and a structural diff; zero runtime dependencies.

### What it does

- `iradiff inventory CONFIG` normalizes prefix-list entries, standard and
  extended ACL entries and static routes with line numbers.
- `iradiff check CONFIG` reports duplicate, shadowed and empty entries,
  duplicate routes and parse errors, one line per finding, and exits 1 when
  any finding is reported.
- `iradiff diff OLD NEW` compares prefix-list entries, whole ACLs, ACL entries
  and static routes, prints added `+` and removed `-` lines and exits 1 when
  changes exist.
- `iradiff stats CONFIG` prints line, prefix-list, ACL, route and finding
  counts.
- 7 finding codes: `prefix-list-duplicate`, `prefix-list-shadowed`,
  `acl-duplicate`, `acl-shadowed`, `acl-empty`, `route-duplicate` and
  `parse-error`.
- Supports classic numbered ACLs, named standard and extended ACLs, service
  names and port operators, dotted or CIDR masks and route distance, name,
  permanent, track and tag attributes.
- Options `--json` (before or after the subcommand) and `--version`.
- Exit 0 clean or completed, 1 findings or changes reported, 2 usage, I/O or
  parse errors for commands that require a valid config.

### Notes

- Python 3.9+, zero runtime dependencies, MIT licensed.
- Read-only and offline: reads config text only, never connects to a device,
  starts subprocesses or writes files.
- Deterministic synthetic example configs under `examples/`; the checked-in
  suite covers parsing, shadowing, diffs, rendering, the CLI and the example
  generator on Python 3.9, 3.11, 3.13 and 3.14.
NOTES
  ok "release published"
fi

say "Done"
printf '  repo     https://github.com/%s\n' "$REPO"
printf '  release  https://github.com/%s/releases/tag/%s\n' "$REPO" "$TAG"
printf '  actions  https://github.com/%s/actions\n' "$REPO"
cat <<'NEXT'

Next: wait for CI to finish on Python 3.9, 3.11, 3.13 and 3.14. Once it is green,
add this line under the first heading in README.md and commit:

  [![CI](https://github.com/davidpluharik-wq/iradiff/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/davidpluharik-wq/iradiff/actions/workflows/ci.yml)

Only add the badge if the run passed; a red badge is worse than no badge.
NEXT
