#!/usr/bin/env bash
set -euo pipefail

[ "$#" -ge 3 ] || { echo "usage: transport-src.sh <name> <version> <work dir> [module@version...]" >&2; exit 1; }
MODULE="gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/$1"
VERSION=$2
OUT=$3
shift 3

SRC=$(go mod download -json "$MODULE@$VERSION" |
  python3 -c 'import sys, json; print(json.load(sys.stdin)["Dir"])')
rm -rf "$OUT"
cp -r "$SRC" "$OUT"
chmod -R u+w "$OUT"
[ "$#" = 0 ] || (cd "$OUT" && go get "$@" >&2)
echo "$OUT"
