#!/usr/bin/env bash
set -euo pipefail

: "${GOVULNCHECK:?set GOVULNCHECK to a golang.org/x/vuln version}"
[ "$#" -gt 0 ] || { echo "usage: vulncheck.sh <go binary>..." >&2; exit 1; }

GOOS= GOARCH= CGO_ENABLED=0 go install "golang.org/x/vuln/cmd/govulncheck@$GOVULNCHECK"
bin="$(go env GOPATH)/bin/govulncheck"
status=0
for f in "$@"; do
  if out=$("$bin" -mode=binary "$f" 2>&1); then
    echo "$f: no known vulnerabilities"
  else
    echo "::error::$f has known vulnerabilities"
    echo "$out"
    status=1
  fi
done
exit "$status"
