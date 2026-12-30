#!/usr/bin/env bash
set -euo pipefail
# Print exactly one validated tag. No publishing or tag mutation.
ref="${1:-}"
commit="${2:-}"
fail(){ echo "release-ref: $*" >&2; exit 1; }
[[ "$commit" =~ ^[0-9a-f]{40}$ ]] || fail "invalid commit"
[[ "$(git rev-parse HEAD)" == "$commit" ]] || fail "checkout differs from requested release commit"

case "$ref" in
  refs/heads/main|refs/heads/feature/desktop-tray)
    tag="$(git show "$commit:.github/first-release-v0.1.0")" || fail "missing first-release marker"
    [[ "$tag" == v0.1.0 ]] || fail "invalid first-release marker"
    ;;
  refs/tags/v*)
    tag="${ref#refs/tags/}"
    [[ "$tag" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || fail "expected stable vMAJOR.MINOR.PATCH"
    [[ "$(git rev-parse "$ref^{commit}")" == "$commit" ]] || fail "tag target differs from tested commit"
    ;;
  *) fail "unsupported release ref" ;;
esac
# Preview is deliberately non-publishing; only real release refs require main
# ancestry. The workflow's publish job independently excludes the preview.
if [[ "$ref" != refs/heads/feature/desktop-tray ]]; then
  git merge-base --is-ancestor "$commit" refs/remotes/origin/main || fail "release commit is not in main history"
fi
# Initial main marker may create a tag only if it is absent. Refuse moving it.
if [[ "$ref" == refs/heads/main ]] && git show-ref --verify --quiet "refs/tags/$tag"; then
  [[ "$(git rev-parse "refs/tags/$tag^{commit}")" == "$commit" ]] || fail "first-release tag already points elsewhere"
fi
printf '%s\n' "$tag"
