#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CORE="$ROOT/vendor/xray-core"
PATCH="$ROOT/patches/autoselect-startup-scan.patch"

[ -d "$CORE" ] || { echo "::error::vendor/xray-core was not fetched" >&2; exit 1; }
[ -f "$PATCH" ] || { echo "::error::Auto Select patch is missing" >&2; exit 1; }

if git -C "$CORE" apply --reverse --check "$PATCH" >/dev/null 2>&1; then
  echo "Auto Select startup-scan patch is already applied"
  exit 0
fi

git -C "$CORE" apply --check "$PATCH"
git -C "$CORE" apply "$PATCH"
echo "Applied Auto Select startup-scan patch to vendor/xray-core"
