#!/usr/bin/env bash
# Install the repository's release pre-push hook.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
git -C "$root" config core.hooksPath .githooks
chmod +x "$root/.githooks/pre-push" "$root/contrib/release.sh" "$root/contrib/release_preflight.sh"
echo "installed core.hooksPath=.githooks"
echo "the pre-push hook now blocks v* tags whose version files do not match"
