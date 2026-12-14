#!/usr/bin/env bash
# One-command node release: bump version files, verify, commit, sign tag.
# It intentionally does not push. Review the commit and run:
#   git push origin main
#   git push origin refs/tags/vX.Y.Z
# The installed pre-push hook and the release workflow validate the tag tree.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
tag=${1:-}

if [[ ! "$tag" =~ ^v([0-9]+)\.([0-9]+)\.([0-9]+)$ ]]; then
    echo "usage: $0 vX.Y.Z" >&2
    echo "example: $0 v1.6.33" >&2
    exit 2
fi
version=${tag#v}
major=${BASH_REMATCH[1]}
minor=${BASH_REMATCH[2]}
build=${BASH_REMATCH[3]}

cd "$root"

if [[ -n "$(git status --porcelain)" ]]; then
    echo "release: working tree is not clean; commit or stash first" >&2
    git status --short >&2
    exit 1
fi

if git rev-parse -q --verify "refs/tags/${tag}" >/dev/null; then
    echo "release: tag ${tag} already exists" >&2
    exit 1
fi

notes="doc/release-notes-${tag}.md"
if [[ ! -s "$notes" ]]; then
    echo "release: write ${notes} before running this script" >&2
    exit 1
fi

rewrite() {
    local expr=$1 file=$2 tmp
    tmp=$(mktemp "${file}.XXXXXX")
    sed -E "$expr" "$file" > "$tmp"
    mv "$tmp" "$file"
}

rewrite "s/^define\(_RCPU_CLIENT_VERSION_MAJOR, [0-9]+\)$/define(_RCPU_CLIENT_VERSION_MAJOR, ${major})/" configure.ac
rewrite "s/^define\(_RCPU_CLIENT_VERSION_MINOR, [0-9]+\)$/define(_RCPU_CLIENT_VERSION_MINOR, ${minor})/" configure.ac
rewrite "s/^define\(_RCPU_CLIENT_VERSION_BUILD, [0-9]+\)$/define(_RCPU_CLIENT_VERSION_BUILD, ${build})/" configure.ac
rewrite "s/^\*\*Current release\*\*: \*\*v[0-9][0-9.]*\*\*$/**Current release**: **v${version}**/" README.md

git diff --check
if command -v python3 >/dev/null 2>&1; then
    python3 "$root/contrib/verify_params_doc.py"
fi

created_commit=0
created_tag=0
cleanup() {
    local status=$?
    trap - EXIT
    if [[ $status -ne 0 ]]; then
        if [[ $created_tag == 1 ]]; then
            git tag -d "$tag" >/dev/null 2>&1 || true
        fi
        if [[ $created_commit == 1 ]]; then
            git reset --hard HEAD^ >/dev/null 2>&1 || true
        else
            git checkout -- configure.ac README.md >/dev/null 2>&1 || true
        fi
    fi
    exit "$status"
}
trap cleanup EXIT

git add configure.ac README.md "$notes"
git commit -m "release: RCPU Core ${tag}"
created_commit=1

GIT_COMMITTER_NAME="${GIT_COMMITTER_NAME:-RCPU}" \
GIT_COMMITTER_EMAIL="${GIT_COMMITTER_EMAIL:-rcpudevs@proton.me}" \
git tag -s "$tag" -m "RCPU Core ${tag}"
created_tag=1

# The tag now exists, so preflight can inspect the tag tree rather than the
# worktree. A failure here rolls back the tag and release commit.
"$root/contrib/release_preflight.sh" "$tag"
trap - EXIT
echo
echo "release commit and signed tag created. Review, then push:"
echo "  git push origin HEAD:main"
echo "  git push origin refs/tags/${tag}"
