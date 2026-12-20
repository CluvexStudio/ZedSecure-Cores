#!/usr/bin/env bash
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
FW="$(cd "${1:?folder with the unpacked xcframeworks}" && pwd)"
MODE="${2:-run}"
IOS_VERSION="${IOS_VERSION:-15.0}"
WORK="${WORK:-$(mktemp -d)}"
LINK=(-lresolv -lz
  -framework CoreFoundation -framework CoreGraphics -framework CoreText -framework Foundation
  -framework Security -framework UIKit -framework CFNetwork -framework Network
  -framework MobileCoreServices -framework SystemConfiguration -framework UniformTypeIdentifiers
  -framework CoreTelephony -framework CryptoTokenKit -framework LocalAuthentication)

build() {
  local sdk=$1 slice=$2 target=$3 out=$4
  mkdir -p "$out/Frameworks"
  xcrun --sdk "$sdk" clang -target "$target" -fobjc-arc -fmodules -O1 \
    -F "$FW/Zedcore.xcframework/$slice" -F "$FW/Tor.xcframework/$slice" -F "$FW/ZedScan.xcframework/$slice" -F "$FW/Aether.xcframework/$slice" \
    -I "$FW/HevSocks5Tunnel.xcframework/$slice/Headers" \
    "$HERE/main.m" \
    -framework Zedcore -framework Tor -framework ZedScan -framework Aether \
    "$FW/HevSocks5Tunnel.xcframework/$slice/libhev-socks5-tunnel.a" \
    "${LINK[@]}" -Wl,-dead_strip -Wl,-rpath,@executable_path/Frameworks -o "$out/zedcheck"
  cp -R "$FW/Tor.xcframework/$slice/Tor.framework" "$FW/ZedScan.xcframework/$slice/ZedScan.framework" \
    "$FW/Aether.xcframework/$slice/Aether.framework" "$out/Frameworks/"
  codesign -s - -f "$out/Frameworks/Tor.framework"
  codesign -s - -f "$out/Frameworks/ZedScan.framework"
  codesign -s - -f "$out/Frameworks/Aether.framework"
  codesign -s - -f "$out/zedcheck"
  ls -l "$out/zedcheck"
}

build iphoneos ios-arm64 "arm64-apple-ios$IOS_VERSION" "$WORK/device"
build iphonesimulator ios-arm64-simulator "arm64-apple-ios$IOS_VERSION-simulator" "$WORK/simulator"
echo ">>> the device and simulator slices both link"
[ "$MODE" = link ] && exit 0

device="$(xcrun simctl list devices available -j | python3 -c '
import json, sys
devices = json.load(sys.stdin)["devices"]
for runtime, entries in sorted(devices.items(), reverse=True):
    if "iOS" not in runtime:
        continue
    for entry in entries:
        if entry.get("isAvailable") and entry["name"].startswith("iPhone"):
            print(entry["udid"])
            sys.exit(0)
sys.exit(1)
')"
xcrun simctl boot "$device" 2>/dev/null || true
xcrun simctl bootstatus "$device" -b >/dev/null

log="$WORK/simulator.log"
xcrun simctl spawn "$device" "$WORK/simulator/zedcheck" 150 > "$log" 2>&1 &
pid=$!
for _ in $(seq 1 120); do
  grep -q "^xray start" "$log" && break
  kill -0 "$pid" 2>/dev/null || break
  sleep 1
done
grep -q "^xray start 1" "$log" || { cat "$log"; echo "xray did not start in the simulator" >&2; exit 1; }
code="$(curl -sS --max-time 25 --socks5-hostname 127.0.0.1:10808 -o /dev/null -w '%{http_code}' https://www.gstatic.com/generate_204 || true)"
warp=000
for _ in $(seq 1 24); do
  warp="$(curl -sS --max-time 10 --socks5-hostname 127.0.0.1:1819 -o /dev/null -w '%{http_code}' https://www.gstatic.com/generate_204 || true)"
  [ "$warp" = 204 ] && break
  kill -0 "$pid" 2>/dev/null || break
  sleep 5
done
wait "$pid" || true
cat "$log"
echo ">>> a request through xray in the simulator answered $code"
[ "$code" = 204 ] || { echo "no traffic went through xray in the simulator" >&2; exit 1; }
echo ">>> a request through Aether (WARP over MASQUE) in the simulator answered $warp"
grep -q '^aether {"version":"2\.' "$log" || { echo "the Aether core is not linked" >&2; exit 1; }
grep -qE '^accel (repaired=\[aes\+gcm|.*already=\[aes)' "$log" || { echo "hardware AES is off" >&2; exit 1; }
grep -q '^pt {.*"obfs4"' "$log" || { echo "the bridge listeners did not start" >&2; exit 1; }
grep -q '^pt {.*"conjure"' "$log" || { echo "the conjure listener did not start" >&2; exit 1; }
grep -q '^tor .*0\.4\.' "$log" && grep -q "^zedscan " "$log" && grep -q "^done" "$log" || { echo "the check did not finish" >&2; exit 1; }
