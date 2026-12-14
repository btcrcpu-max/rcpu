#!/usr/bin/env bash
# Fail unless the tag's own tree contains matching version files.
# Never read the worktree: a newer worktree with a tag pointing at an older
# commit must not pass.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
tag=${1:-}

if [[ ! "$tag" =~ ^v([0-9]+)\.([0-9]+)\.([0-9]+)$ ]]; then
    echo "usage: $0 vX.Y.Z" >&2
    exit 2
fi
version=${tag#v}
major=${BASH_REMATCH[1]}
minor=${BASH_REMATCH[2]}
build=${BASH_REMATCH[3]}

if ! git -C "$root" rev-parse -q --verify "refs/tags/${tag}" >/dev/null; then
    echo "release preflight: tag ${tag} does not exist; the worktree is not evidence" >&2
    exit 1
fi

tag_commit=$(git -C "$root" rev-parse "${tag}^{commit}")
conf=$(git -C "$root" show "${tag_commit}:configure.ac")
readme=$(git -C "$root" show "${tag_commit}:README.md")
notes=$(git -C "$root" show "${tag_commit}:doc/release-notes-${tag}.md" 2>/dev/null || true)

conf_major=$(printf '%s\n' "$conf" | sed -n 's/^define(_RCPU_CLIENT_VERSION_MAJOR, \([0-9][0-9]*\))$/\1/p' | head -n 1)
conf_minor=$(printf '%s\n' "$conf" | sed -n 's/^define(_RCPU_CLIENT_VERSION_MINOR, \([0-9][0-9]*\))$/\1/p' | head -n 1)
conf_build=$(printf '%s\n' "$conf" | sed -n 's/^define(_RCPU_CLIENT_VERSION_BUILD, \([0-9][0-9]*\))$/\1/p' | head -n 1)
conf_version="${conf_major}.${conf_minor}.${conf_build}"

if [[ "$conf_version" != "$version" ]]; then
    echo "release preflight: tag ${tag} tree has configure.ac ${conf_version}" >&2
    echo "the tag must point at the commit that bumps configure.ac" >&2
    exit 1
fi

readme_line=$(printf '%s\n' "$readme" | grep -m 1 '^\*\*Current release\*\*: \*\*v[0-9][0-9.]*\*\*$' || true)
readme_version=$(printf '%s\n' "$readme_line" | sed -n 's/^\*\*Current release\*\*: \*\*v\([0-9][0-9.]*\)\*\*$/\1/p')
if [[ "$readme_version" != "$version" ]]; then
    echo "release preflight: tag ${tag} tree README.md says '${readme_version:-missing}'" >&2
    exit 1
fi

if [[ -z "$notes" ]]; then
    echo "release preflight: tag ${tag} tree is missing doc/release-notes-${tag}.md" >&2
    exit 1
fi

echo "release preflight OK: ${tag} (tag tree configure.ac, README.md, release notes)"
