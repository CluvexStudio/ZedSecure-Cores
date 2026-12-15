#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export GOTOOLCHAIN="${GOTOOLCHAIN:-go1.27.5}"
export PATH="$HOME/go/bin:$PATH"
export GOFLAGS=-mod=mod

GOMOBILE_VERSION="${GOMOBILE_VERSION:-v0.1.12}"
IOS_VERSION="${IOS_VERSION:-15.0}"
TARGETS="${TARGETS:-ios/arm64,iossimulator/arm64}"
LYREBIRD="${LYREBIRD:?set LYREBIRD to the lyrebird version}"
CONJURE="${CONJURE:?set CONJURE to the conjure version}"
FORCED_DEPS="${FORCED_DEPS:-}"
OUT="${OUT:-$ROOT/out/ios}"
WRAPPER="$ROOT/vendor/AndroidLibXrayLite"
PT="gitlab.torproject.org/tpo/anti-censorship/pluggable-transports"

[ -d "$WRAPPER" ] || { echo "run scripts/fetch.sh first" >&2; exit 1; }

PTLS_MODULE="github.com/Psiphon-Labs/psiphon-tls"
PTLS_VERSION="$(grep -m1 "^[[:space:]]*$PTLS_MODULE " "$WRAPPER/go.mod" | awk '{print $2}')"
[ -n "$PTLS_VERSION" ] || { echo "no $PTLS_MODULE in AndroidLibXrayLite/go.mod" >&2; exit 1; }
PTLS_SRC="$(cd "$(mktemp -d)" && go mod download -json "$PTLS_MODULE@$PTLS_VERSION" | sed -n 's/^[[:space:]]*"Dir": "\(.*\)",$/\1/p')"
[ -d "$PTLS_SRC" ] || { echo "could not download $PTLS_MODULE@$PTLS_VERSION" >&2; exit 1; }
PTLS_DIR="$ROOT/reference/psiphon-tls"
rm -rf "$PTLS_DIR"
cp -r "$PTLS_SRC" "$PTLS_DIR"
chmod -R u+w "$PTLS_DIR"
if command -v patch >/dev/null; then
  patch -d "$PTLS_DIR" -p1 < "$ROOT/patches/psiphon-tls-go1.27.patch"
else
  ( cd "$PTLS_DIR" && git apply -p1 "$ROOT/patches/psiphon-tls-go1.27.patch" )
fi

cd "$WRAPPER"
go mod edit -replace "$PTLS_MODULE=../../reference/psiphon-tls"
rm -rf zedios
cp -r "$ROOT/ios/zedios" zedios
go get "$PT/lyrebird@$LYREBIRD" "$PT/conjure@$CONJURE" "github.com/sagernet/gomobile@$GOMOBILE_VERSION"

older() {
  python3 - "$1" "$2" <<'EOF'
import re
import sys

def key(v):
    m = re.match(r"v(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+.*)?$", v)
    if not m:
        return (0, 0, 0, 0, ())
    pre = m.group(4)
    base = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    if pre is None:
        return base + (1, ())
    return base + (0, tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split(".")))

sys.exit(0 if key(sys.argv[1]) < key(sys.argv[2]) else 1)
EOF
}

for dep in $FORCED_DEPS; do
  module="${dep%@*}"
  want="${dep#*@}"
  have="$(go list -m -f '{{.Version}}' "$module" 2>/dev/null || true)"
  if [ -z "$have" ] || older "$have" "$want"; then
    echo ">>> $module $have -> $want"
    go get "$module@$want"
  fi
done

RO_MODULE="github.com/refraction-networking/obfs4"
RO_VERSION="$(go list -m -f '{{.Version}}' "$RO_MODULE")"
RO_SRC="$(go mod download -json "$RO_MODULE@$RO_VERSION" | sed -n 's/^[[:space:]]*"Dir": "\(.*\)",$/\1/p')"
RO_DIR="$ROOT/reference/refraction-obfs4"
rm -rf "$RO_DIR"
cp -r "$RO_SRC" "$RO_DIR"
chmod -R u+w "$RO_DIR"
sed -i.orig 's/biasCmdArg = "obfs4-distBias"/biasCmdArg = "conjure-obfs4-distBias"/' "$RO_DIR/transports/obfs4/obfs4.go"
rm -f "$RO_DIR/transports/obfs4/obfs4.go.orig"
grep -q '"conjure-obfs4-distBias"' "$RO_DIR/transports/obfs4/obfs4.go" || { echo "could not rename the obfs4-distBias flag of $RO_MODULE" >&2; exit 1; }
go mod edit -replace "$RO_MODULE=../../reference/refraction-obfs4"

SINGBOX_VERSION="$(go list -m -f '{{.Version}}' github.com/sagernet/sing-box | sed 's/^v//')"
TAGS="$(paste -sd, "$ROOT/singbox-tags.txt"),with_low_memory,grpcnotrace"
LDFLAGS="-checklinkname=0 -s -w -X runtime.godebugDefault=multipathtcp=0,tlssha1=1 -X github.com/sagernet/sing-box/constant.Version=$SINGBOX_VERSION"

PACKAGES=(
  github.com/2dust/AndroidLibXrayLite
  github.com/2dust/AndroidLibXrayLite/zedios
  github.com/sagernet/sing-box/experimental/libbox
  github.com/Psiphon-Labs/psiphon-tunnel-core/MobileLibrary/psi
  zeddns
  masterdnsvpn-go/mobile
)

go list -m "$PT/lyrebird" "$PT/conjure" "$PT/snowflake/v2" github.com/refraction-networking/conjure github.com/sagernet/gomobile

for extra in "" ",iossimulator"; do
  CGO_ENABLED=1 GOOS=ios GOARCH=arm64 go list -deps -tags "$TAGS$extra" "${PACKAGES[@]}" > /dev/null
done

[ "${PREPARE_ONLY:-0}" = 1 ] && exit 0

( cd "$(mktemp -d)" && GOFLAGS= go install "github.com/sagernet/gomobile/cmd/gomobile@$GOMOBILE_VERSION" "github.com/sagernet/gomobile/cmd/gobind@$GOMOBILE_VERSION" )

mkdir -p "$OUT"
rm -rf "$OUT/Zedcore.xcframework"
echo ">>> gomobile bind $TARGETS with $(go version)"
gomobile bind -v -trimpath -target="$TARGETS" -iosversion="$IOS_VERSION" -tags="$TAGS" -ldflags="$LDFLAGS" -o "$OUT/Zedcore.xcframework" "${PACKAGES[@]}"

for slice in ios-arm64 ios-arm64-simulator; do
  [ -d "$OUT/Zedcore.xcframework/$slice" ] || { echo "Zedcore.xcframework has no $slice" >&2; exit 1; }
done
headers="$(find "$OUT/Zedcore.xcframework/ios-arm64" -name '*.objc.h' -exec basename {} \; | sort | tr '\n' ' ')"
echo ">>> headers: $headers"
for h in Libv2ray Zedios Libbox Psi Zeddns Masterdns; do
  grep -q "$h.objc.h" <<< "$headers" || { echo "Zedcore.xcframework has no $h.objc.h" >&2; exit 1; }
done
( cd "$OUT" && rm -f Zedcore.xcframework.zip && ditto -c -k --sequesterRsrc --keepParent Zedcore.xcframework Zedcore.xcframework.zip )
ls -l "$OUT"
