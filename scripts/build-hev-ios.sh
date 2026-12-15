#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
HEV_VERSION="${HEV_VERSION:-2.20.0}"
IOS_VERSION="${IOS_VERSION:-15.0}"
OUT="${OUT:-$ROOT/out/ios}"
WORK="${WORK:-$ROOT/work/hev-ios}"

rm -rf "$WORK" && mkdir -p "$WORK" "$OUT"
git clone -q --depth 1 --branch "$HEV_VERSION" --recursive https://github.com/heiher/hev-socks5-tunnel "$WORK/src"
cd "$WORK/src"
git apply "$ROOT/patches/hev-2.21-fixes.patch"

build() {
  local sdk=$1 name=$2
  local min="-m$sdk-version-min=$IOS_VERSION"
  make PP="xcrun --sdk $sdk --toolchain $sdk clang" \
       CC="xcrun --sdk $sdk --toolchain $sdk clang" \
       CFLAGS="-arch arm64 $min" \
       LFLAGS="-arch arm64 $min -Wl,-Bsymbolic-functions" static
  mkdir -p "$WORK/$name"
  libtool -static -o "$WORK/$name/libhev-socks5-tunnel.a" \
    bin/libhev-socks5-tunnel.a \
    third-part/lwip/bin/liblwip.a \
    third-part/yaml/bin/libyaml.a \
    third-part/hev-task-system/bin/libhev-task-system.a
  make clean
}

build iphoneos ios-arm64
build iphonesimulator ios-arm64-simulator

mkdir -p "$WORK/include/HevSocks5Tunnel"
cp src/hev-main.h module.modulemap "$WORK/include/HevSocks5Tunnel/"
rm -rf "$OUT/HevSocks5Tunnel.xcframework"
xcodebuild -create-xcframework \
  -library "$WORK/ios-arm64/libhev-socks5-tunnel.a" -headers "$WORK/include" \
  -library "$WORK/ios-arm64-simulator/libhev-socks5-tunnel.a" -headers "$WORK/include" \
  -output "$OUT/HevSocks5Tunnel.xcframework"
for slice in ios-arm64 ios-arm64-simulator; do
  [ "$(nm "$WORK/$slice/libhev-socks5-tunnel.a" 2>/dev/null | grep -c ' T _hev_socks5_tunnel_main_from_str')" -ge 1 ] || { echo "$slice hev has no hev_socks5_tunnel_main_from_str" >&2; exit 1; }
done
( cd "$OUT" && rm -f HevSocks5Tunnel.xcframework.zip && ditto -c -k --sequesterRsrc --keepParent HevSocks5Tunnel.xcframework HevSocks5Tunnel.xcframework.zip )
ls -l "$OUT"
