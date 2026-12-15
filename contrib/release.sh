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
notes="doc/release-notes-${tag}.md"

# Install rollback before touching any file. A failure in sed, git diff,
# verify_params_doc.py, commit, signing or preflight must leave the checkout
# usable. The release-notes file is deliberately allowed to be untracked.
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

dirty=$(git status --porcelain --untracked-files=all | grep -v -F "$notes" || true)
if [[ -n "$dirty" ]]; then
    echo "release: working tree is not clean; commit or stash first" >&2
    printf '%s\n' "$dirty" >&2
    exit 1
fi

if git rev-parse -q --verify "refs/tags/${tag}" >/dev/null; then
    echo "release: tag ${tag} already exists" >&2
    exit 1
fi

if [[ ! -s "$notes" ]]; then
    echo "release: write ${notes} before running this script" >&2
    exit 1
fi

rewrite() {
    local expr=$1 file=$2 tmp
    tmp=$(mktemp "${file}.XXXXXX")
    sed -E "$expr" "$file" > "$tmp"
    cat "$tmp" > "$file"
    rm -f "$tmp"
}

rewrite "s/^define\(_RCPU_CLIENT_VERSION_MAJOR, [0-9]+\)$/define(_RCPU_CLIENT_VERSION_MAJOR, ${major})/" configure.ac
rewrite "s/^define\(_RCPU_CLIENT_VERSION_MINOR, [0-9]+\)$/define(_RCPU_CLIENT_VERSION_MINOR, ${minor})/" configure.ac
rewrite "s/^define\(_RCPU_CLIENT_VERSION_BUILD, [0-9]+\)$/define(_RCPU_CLIENT_VERSION_BUILD, ${build})/" configure.ac
rewrite "s/^\*\*Current release\*\*: \*\*v[0-9][0-9.]*\*\*$/**Current release**: **v${version}**/" README.md

git diff --check

python_bin=""
for candidate in python3 python; do
    if command -v "$candidate" >/dev/null 2>&1 &&
       "$candidate" -c 'import sys; raise SystemExit(0 if sys.version_info[0] >= 3 else 1)'; then
        python_bin=$candidate
        break
    fi
done
if [[ -z "$python_bin" ]]; then
    echo "release: Python 3 (python3 or python) is required for verify_params_doc.py" >&2
    exit 1
fi
"$python_bin" "$root/contrib/verify_params_doc.py"

git add configure.ac README.md "$notes"
git commit -m "release: RCPU Core ${tag}"
created_commit=1

GIT_COMMITTER_NAME="${GIT_COMMITTER_NAME:-RCPU}" \
GIT_COMMITTER_EMAIL="${GIT_COMMITTER_EMAIL:-rcpudevs@proton.me}" \
git tag -s "$tag" -m "RCPU Core ${tag}"
created_tag=1

# The tag now exists, so preflight and signature checks can inspect the tag
# tree rather than the worktree.
if ! git verify-tag --raw "$tag" 2>&1 | grep -q '934D5BC95DD4B3ACFEF521B9547633501FE4B8EE'; then
    echo "release: ${tag} was not signed by the RCPU release key" >&2
    exit 1
fi
"$root/contrib/release_preflight.sh" "$tag"
trap - EXIT
echo
echo "release commit and signed tag created. Review, then push:"
echo "  git push origin HEAD:main"
echo "  git push origin refs/tags/${tag}"
