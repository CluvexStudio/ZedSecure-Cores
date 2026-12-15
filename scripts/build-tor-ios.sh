#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TOR_VERSION="${TOR_VERSION:-0.4.9.18}"
OPENSSL_VERSION="${OPENSSL_VERSION:-3.5.10}"
LIBEVENT_VERSION="${LIBEVENT_VERSION:-2.1.13-stable}"
IOS_VERSION="${IOS_VERSION:-15.0}"
OUT="${OUT:-$ROOT/out/ios}"
WORK="${WORK:-$ROOT/work/tor-ios}"
JOBS="${JOBS:-$(sysctl -n hw.ncpu)}"

mkdir -p "$WORK/src" "$OUT"
fetch() {
  [ -f "$WORK/src/$2" ] || curl -fsSL --retry 3 -o "$WORK/src/$2" "$1"
}
fetch "https://github.com/openssl/openssl/releases/download/openssl-$OPENSSL_VERSION/openssl-$OPENSSL_VERSION.tar.gz" openssl.tar.gz
fetch "https://github.com/libevent/libevent/releases/download/release-$LIBEVENT_VERSION/libevent-$LIBEVENT_VERSION.tar.gz" libevent.tar.gz
fetch "https://archive.torproject.org/tor-package-archive/tor-$TOR_VERSION.tar.gz" tor.tar.gz

apply_patch() {
  if command -v patch >/dev/null; then patch -p1 < "$1"; else git apply -p1 "$1"; fi
}

slice() {
  local name=$1 sdk=$2 ossl=$3 target=$4 minflag=$5 platform=$6
  local build="$WORK/$name"
  local prefix="$build/prefix"
  local sysroot cc flags
  sysroot="$(xcrun --sdk "$sdk" --show-sdk-path)"
  cc="$(xcrun --sdk "$sdk" -f clang)"
  flags="-target $target -isysroot $sysroot -O2"
  rm -rf "$build" && mkdir -p "$build" "$prefix"
  local skip="ac_cv_func_pipe2=no ac_cv_func_accept4=no ac_cv_func_dup3=no ac_cv_func_ppoll=no"

  tar -xzf "$WORK/src/openssl.tar.gz" -C "$build"
  (cd "$build/openssl-$OPENSSL_VERSION" &&
    ./Configure "$ossl" no-shared no-tests no-docs no-apps no-module "$minflag" \
      --prefix="$prefix" --libdir=lib > "$build/openssl.log" 2>&1 &&
    make -j"$JOBS" build_libs >> "$build/openssl.log" 2>&1 &&
    make install_dev >> "$build/openssl.log" 2>&1) || { tail -40 "$build/openssl.log"; exit 1; }

  tar -xzf "$WORK/src/libevent.tar.gz" -C "$build"
  (cd "$build/libevent-$LIBEVENT_VERSION" &&
    ./configure --host=arm-apple-darwin --prefix="$prefix" --disable-shared --enable-static --disable-openssl \
      --disable-samples --disable-libevent-regress --disable-debug-mode $skip \
      CC="$cc" CFLAGS="$flags" LDFLAGS="-target $target -isysroot $sysroot" > "$build/libevent.log" 2>&1 &&
    make -j"$JOBS" >> "$build/libevent.log" 2>&1 &&
    make install >> "$build/libevent.log" 2>&1) || { tail -40 "$build/libevent.log"; exit 1; }

  tar -xzf "$WORK/src/tor.tar.gz" -C "$build"
  local tor="$build/tor-$TOR_VERSION"
  (cd "$tor" &&
    apply_patch "$ROOT/patches/tor-fake-sni.patch" > "$build/tor.log" 2>&1 &&
    ./configure --host=arm-apple-darwin \
      --enable-static-libevent --with-libevent-dir="$prefix" \
      --enable-static-openssl --with-openssl-dir="$prefix" \
      --disable-asciidoc --disable-manpage --disable-html-manual --disable-unittests \
      --disable-tool-name-check --disable-module-relay --disable-module-dirauth \
      --disable-lzma --disable-zstd --disable-seccomp --disable-libscrypt --disable-linker-hardening $skip \
      CC="$cc" CFLAGS="$flags" LDFLAGS="-target $target -isysroot $sysroot" >> "$build/tor.log" 2>&1 &&
    make -j"$JOBS" libtor.a >> "$build/tor.log" 2>&1) || { tail -60 "$build/tor.log"; exit 1; }

  local fw="$build/Tor.framework"
  mkdir -p "$fw/Headers" "$fw/Modules"
  "$cc" -target "$target" -isysroot "$sysroot" -dynamiclib \
    -install_name @rpath/Tor.framework/Tor -compatibility_version 1 -current_version 1 \
    -Wl,-force_load,"$tor/libtor.a" "$prefix/lib/libevent.a" "$prefix/lib/libssl.a" "$prefix/lib/libcrypto.a" \
    -lz -Wl,-exported_symbols_list,"$ROOT/ios/tor/exports.txt" -Wl,-dead_strip \
    -o "$fw/Tor" || { echo "linking Tor.framework for $name failed" >&2; exit 1; }
  xcrun --sdk "$sdk" strip -x "$fw/Tor"
  cp "$tor/src/feature/api/tor_api.h" "$ROOT/ios/tor/Tor.h" "$fw/Headers/"
  cp "$ROOT/ios/tor/module.modulemap" "$fw/Modules/"
  cp "$tor/src/config/geoip" "$tor/src/config/geoip6" "$fw/"
  sed -e "s/@TOR_VERSION@/$TOR_VERSION/" -e "s/@PLATFORM@/$platform/" -e "s/@IOS_VERSION@/$IOS_VERSION/" \
    "$ROOT/ios/tor/Info.plist" > "$fw/Info.plist"
  plutil -lint "$fw/Info.plist"

  local exported
  exported="$(nm -gU "$fw/Tor" | awk '{print $NF}' | sort | tr '\n' ' ')"
  echo ">>> $name exports: $exported"
  for sym in $(cat "$ROOT/ios/tor/exports.txt"); do
    echo " $exported " | grep -q " $sym " || { echo "$name Tor does not export $sym" >&2; exit 1; }
  done
  [ "$(nm -gU "$fw/Tor" | awk '{print $NF}' | grep -vc '^_tor_')" = 0 ] || { echo "$name Tor exports more than the tor API" >&2; exit 1; }
  grep -aq -- '--fake-hosts' "$fw/Tor" || { echo "$name Tor was built without the fake SNI patch" >&2; exit 1; }
  otool -L "$fw/Tor"
}

slice ios-arm64 iphoneos ios64-xcrun "arm64-apple-ios$IOS_VERSION" "-mios-version-min=$IOS_VERSION" iPhoneOS
slice ios-arm64-simulator iphonesimulator iossimulator-arm64-xcrun "arm64-apple-ios$IOS_VERSION-simulator" "-mios-simulator-version-min=$IOS_VERSION" iPhoneSimulator

rm -rf "$OUT/Tor.xcframework"
xcodebuild -create-xcframework \
  -framework "$WORK/ios-arm64/Tor.framework" \
  -framework "$WORK/ios-arm64-simulator/Tor.framework" \
  -output "$OUT/Tor.xcframework"
( cd "$OUT" && rm -f Tor.xcframework.zip && ditto -c -k --sequesterRsrc --keepParent Tor.xcframework Tor.xcframework.zip )
ls -l "$OUT"
