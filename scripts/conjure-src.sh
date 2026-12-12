#!/usr/bin/env bash
set -euo pipefail

: "${CONJURE:?set CONJURE to the conjure module version}"
: "${CONJURE_DEPS:?set CONJURE_DEPS to the module@version list}"
OUT="${1:?usage: conjure-src.sh <work dir>}"

SRC=$(go mod download -json "gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/conjure@$CONJURE" |
  python3 -c 'import sys, json; print(json.load(sys.stdin)["Dir"])')
rm -rf "$OUT"
cp -r "$SRC" "$OUT"
chmod -R u+w "$OUT"
[ -d "$OUT/client" ] || { echo "conjure $CONJURE has no client directory" >&2; exit 1; }
(cd "$OUT" && go get $CONJURE_DEPS >&2)
echo "$OUT"
