#!/usr/bin/env bash
# Fail unless the version in configure.ac, README.md and the release notes
# agree with the tag being released. Safe to run before creating/pushing a tag.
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

conf_major=$(sed -n 's/^define(_RCPU_CLIENT_VERSION_MAJOR, \([0-9][0-9]*\))$/\1/p' "$root/configure.ac" | head -n 1)
conf_minor=$(sed -n 's/^define(_RCPU_CLIENT_VERSION_MINOR, \([0-9][0-9]*\))$/\1/p' "$root/configure.ac" | head -n 1)
conf_build=$(sed -n 's/^define(_RCPU_CLIENT_VERSION_BUILD, \([0-9][0-9]*\))$/\1/p' "$root/configure.ac" | head -n 1)
conf_version="${conf_major}.${conf_minor}.${conf_build}"

if [[ "$conf_version" != "$version" ]]; then
    echo "release preflight: configure.ac is ${conf_version}, tag is ${tag}" >&2
    echo "bump configure.ac first (use contrib/release.sh)" >&2
    exit 1
fi

readme_line=$(grep -m 1 '^\*\*Current release\*\*: \*\*v[0-9][0-9.]*\*\*$' "$root/README.md" || true)
readme_version=$(printf '%s\n' "$readme_line" | sed -n 's/^\*\*Current release\*\*: \*\*v\([0-9][0-9.]*\)\*\*$/\1/p')
if [[ "$readme_version" != "$version" ]]; then
    echo "release preflight: README.md says '${readme_version:-missing}', tag is ${tag}" >&2
    exit 1
fi

notes="$root/doc/release-notes-${tag}.md"
if [[ ! -s "$notes" ]]; then
    echo "release preflight: missing or empty doc/release-notes-${tag}.md" >&2
    exit 1
fi

echo "release preflight OK: ${tag} (configure.ac, README.md, release notes)"
