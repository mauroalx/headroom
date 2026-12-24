#!/bin/sh
# Checks that a release tag may be published:
#   - it is vMAJOR.MINOR.PATCH, optionally with -rc.N;
#   - it equals "v" + the version in Cargo.toml at COMMIT;
#   - COMMIT is on the main branch (origin/main must be fetched).
# Usage: scripts/release-check.sh TAG [COMMIT]   (COMMIT defaults to TAG)
# Prints "prerelease=true|false" on success; exits non-zero otherwise.
set -eu

tag=${1:?usage: release-check.sh TAG [COMMIT]}
commit=${2:-$tag}
main=${RELEASE_MAIN_REF:-origin/main}

if ! printf '%s\n' "$tag" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?$'; then
    echo "release-check: tag '$tag' is not vMAJOR.MINOR.PATCH[-rc.N]" >&2
    exit 1
fi
sha=$(git rev-parse --verify --quiet "$commit^{commit}") || {
    echo "release-check: '$commit' is not a commit" >&2
    exit 1
}
version=$(git show "$sha:Cargo.toml" |
    sed -n '/^\[package\]/,/^\[/{s/^version *= *"\([^"]*\)".*/\1/p;}' | head -n 1)
if [ "v$version" != "$tag" ]; then
    echo "release-check: tag '$tag' does not match Cargo.toml version '$version' at $sha" >&2
    exit 1
fi
if ! git merge-base --is-ancestor "$sha" "$main"; then
    echo "release-check: $sha is not on $main" >&2
    exit 1
fi
case $tag in
*-*) echo "prerelease=true" ;;
*) echo "prerelease=false" ;;
esac
