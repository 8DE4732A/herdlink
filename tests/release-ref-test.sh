#!/usr/bin/env bash
set -euo pipefail
script="$(cd "$(dirname "$0")/.." && pwd)/scripts/release-ref.sh"
repo="$(mktemp -d)"
trap 'rm -rf "$repo"' EXIT
cd "$repo"
git init -q -b main
git config user.email fixture@example.invalid
git config user.name Fixture
git commit --allow-empty -qm initial
initial="$(git rev-parse HEAD)"
git update-ref refs/remotes/origin/main "$initial"
fail(){ if bash "$script" "$@" >/dev/null 2>&1; then echo "unexpected acceptance: $*" >&2; exit 1; fi; }
fail refs/heads/main "$initial"
mkdir -p .github
printf 'v0.1.0\n' > .github/first-release-v0.1.0
git add .github
git commit -qm marker
commit="$(git rev-parse HEAD)"
# Preview works without main ancestry; real main is rejected until merged.
[[ "$(bash "$script" refs/heads/feature/desktop-tray "$commit")" == v0.1.0 ]]
fail refs/heads/main "$commit"
git update-ref refs/remotes/origin/main "$commit"
[[ "$(bash "$script" refs/heads/main "$commit")" == v0.1.0 ]]
git tag v0.1.0 "$initial"
fail refs/heads/main "$commit"
fail refs/tags/v0.1.0 "$commit"
git tag v0.2.0 "$commit"
[[ "$(bash "$script" refs/tags/v0.2.0 "$commit")" == v0.2.0 ]]
git tag -a v1.2.3 -m annotated "$commit"
[[ "$(bash "$script" refs/tags/v1.2.3 "$commit")" == v1.2.3 ]]
for tag in v01.2.3 v1.2 v1.2.3-rc.1 v1.2.3+build; do
 git tag "$tag" "$commit"; fail "refs/tags/$tag" "$commit"
done
fail refs/heads/other "$commit"
fail refs/tags/v1.2.3 "$initial"
git commit --allow-empty -qm unmerged
unmerged="$(git rev-parse HEAD)"
git tag v2.0.0 "$unmerged"
fail refs/tags/v2.0.0 "$unmerged"
echo "release ref validation passed"
