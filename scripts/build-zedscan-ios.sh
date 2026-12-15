#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IOS_VERSION="${IOS_VERSION:-15.0}"
OUT="${OUT:-$ROOT/out/ios}"
WORK="${WORK:-$ROOT/work/zedscan-ios}"
SRC="$ROOT/ios/zedscan"
VERSION="$(sed -n 's/^version = "\(.*\)"$/\1/p' "$ROOT/zedscan/Cargo.toml" | head -1)"
export IPHONEOS_DEPLOYMENT_TARGET="$IOS_VERSION"

rm -rf "$WORK" && mkdir -p "$WORK" "$OUT"
rustup target add aarch64-apple-ios aarch64-apple-ios-sim

slice() {
  local target=$1 name=$2 platform=$3
  ( cd "$SRC" && cargo rustc --release --locked --target "$target" -- -C link-arg=-Wl,-install_name,@rpath/ZedScan.framework/ZedScan )
  local fw="$WORK/$name/ZedScan.framework"
  mkdir -p "$fw/Headers" "$fw/Modules"
  cp "$SRC/target/$target/release/libzedscan_ios.dylib" "$fw/ZedScan"
  cp "$SRC/framework/zedscan.h" "$fw/Headers/"
  cp "$SRC/framework/module.modulemap" "$fw/Modules/"
  sed -e "s/@VERSION@/$VERSION/" -e "s/@PLATFORM@/$platform/" -e "s/@IOS_VERSION@/$IOS_VERSION/" \
    "$SRC/framework/Info.plist" > "$fw/Info.plist"
  plutil -lint "$fw/Info.plist"
  local exported
  exported="$(nm -gU "$fw/ZedScan" | awk '{print $NF}')"
  echo ">>> $name exports: $(tr '\n' ' ' <<< "$exported")"
  [ "$(grep -c '^_zedscan_' <<< "$exported")" -ge 7 ] || { echo "$name ZedScan exports too few scanner functions" >&2; exit 1; }
  [ "$(grep -vc '^_zedscan_' <<< "$exported")" = 0 ] || { echo "$name ZedScan exports more than the scanner API" >&2; exit 1; }
  otool -L "$fw/ZedScan"
}

slice aarch64-apple-ios ios-arm64 iPhoneOS
slice aarch64-apple-ios-sim ios-arm64-simulator iPhoneSimulator

rm -rf "$OUT/ZedScan.xcframework"
xcodebuild -create-xcframework \
  -framework "$WORK/ios-arm64/ZedScan.framework" \
  -framework "$WORK/ios-arm64-simulator/ZedScan.framework" \
  -output "$OUT/ZedScan.xcframework"
( cd "$OUT" && rm -f ZedScan.xcframework.zip && ditto -c -k --sequesterRsrc --keepParent ZedScan.xcframework ZedScan.xcframework.zip )
ls -l "$OUT"
