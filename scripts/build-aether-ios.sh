#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IOS_VERSION="${IOS_VERSION:-15.0}"
OUT="${OUT:-$ROOT/out/ios}"
WORK="${WORK:-$ROOT/work/aether-ios}"
SRC="$ROOT/vendor/aether/aether"
TEMPLATE="$ROOT/ios/aether/framework"
VERSION="$(sed -n 's/^version = "\(.*\)"$/\1/p' "$SRC/Cargo.toml" | head -1)"
export IPHONEOS_DEPLOYMENT_TARGET="$IOS_VERSION"

rm -rf "$WORK" && mkdir -p "$WORK" "$OUT"
rustup target add aarch64-apple-ios aarch64-apple-ios-sim
command -v cmake >/dev/null || brew install cmake

slice() {
  local target=$1 name=$2 platform=$3
  ( cd "$SRC" && cargo rustc --release --locked --lib --crate-type cdylib --target "$target" \
      -- -C link-arg=-Wl,-install_name,@rpath/Aether.framework/Aether )
  local fw="$WORK/$name/Aether.framework"
  mkdir -p "$fw/Headers" "$fw/Modules"
  cp "$SRC/target/$target/release/libaether.dylib" "$fw/Aether"
  cp "$TEMPLATE/aether.h" "$fw/Headers/"
  cp "$TEMPLATE/module.modulemap" "$fw/Modules/"
  sed -e "s/@VERSION@/$VERSION/" -e "s/@PLATFORM@/$platform/" -e "s/@IOS_VERSION@/$IOS_VERSION/" \
    "$TEMPLATE/Info.plist" > "$fw/Info.plist"
  plutil -lint "$fw/Info.plist"
  local exported
  exported="$(nm -gU "$fw/Aether" | awk '{print $NF}')"
  echo ">>> $name exports $(grep -c '^_aether_' <<< "$exported") aether functions"
  [ "$(grep -c '^_aether_' <<< "$exported")" -ge 19 ] || { echo "$name Aether exports too few core functions" >&2; exit 1; }
  local extra
  extra="$(grep -v '^_aether_' <<< "$exported" || true)"
  [ -z "$extra" ] || echo ">>> $name also exports: $(tr '\n' ' ' <<< "$extra")"
  local minos
  minos="$(otool -l "$fw/Aether" | awk '/LC_BUILD_VERSION/{f=1} f&&$1=="minos"{print $2; exit}')"
  echo ">>> $name minimum iOS: $minos"
  otool -L "$fw/Aether"
  ls -l "$fw/Aether"
}

slice aarch64-apple-ios ios-arm64 iPhoneOS
slice aarch64-apple-ios-sim ios-arm64-simulator iPhoneSimulator

rm -rf "$OUT/Aether.xcframework"
xcodebuild -create-xcframework \
  -framework "$WORK/ios-arm64/Aether.framework" \
  -framework "$WORK/ios-arm64-simulator/Aether.framework" \
  -output "$OUT/Aether.xcframework"
cp "$ROOT/vendor/aether/LICENSE" "$OUT/Aether.xcframework/LICENSE"
( cd "$OUT" && rm -f Aether.xcframework.zip && ditto -c -k --sequesterRsrc --keepParent Aether.xcframework Aether.xcframework.zip )
ls -l "$OUT"
