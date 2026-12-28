#!/usr/bin/env bash
# build.sh — netgate-ksu: compile BPF objects, daemon, module zip.
# The netd overlay is made on the phone (netgated netd-patch, customize.sh).
set -euo pipefail
cd "$(dirname "$0")"

NDK=${NDK:-/opt/android/sdk/ndk/27.2.12479018/toolchains/llvm/prebuilt/linux-x86_64}
CC="$NDK/bin/clang"
SYS=$NDK/sysroot
ANDROID_API=${ANDROID_API:-33}
OUT=out
BPF_INC="-I bpf -I $SYS/usr/include/aarch64-linux-android"
# an overlay or stock hash left by an older build must not ship
rm -rf "$OUT/system" "$OUT/config/netd.stock.sha256"
mkdir -p "$OUT/bin" "$OUT/bpf" "$OUT/scripts" "$OUT/config" "$OUT/webroot" "$OUT/companion"

echo "== companion app =="
APK=companion/out/netgate-companion.apk
# signed with the release key: made again (this asks for the keystore
# password) only when its sources are newer than the APK
if [ ! -f "$APK" ] || [ -n "$(find companion -path companion/out -prune -o -type f -newer "$APK" -print)" ]; then
	companion/build.sh
fi
cp "$APK" "$OUT/companion/"
echo "$APK"

echo "== bpf object =="
"$CC" --target=bpfel -D__BPF__ --sysroot="$SYS" -O2 -Wall -Werror \
	-c bpf/netgate.bpf.c -o "$OUT/bpf/netgate.bpf.o" $BPF_INC
"$CC" --target=bpfel -D__BPF__ --sysroot="$SYS" -O2 -Wall -Werror \
	-c bpf/netgate_obs.bpf.c -o "$OUT/bpf/netgate_obs.bpf.o" $BPF_INC

echo "== netgated (static aarch64) =="
SRC="src/main.c src/route.c src/util.c src/json.c src/bp.c src/plane.c src/dns.c src/pol.c src/mon.c src/hist.c src/fw.c src/radio.c src/api.c src/persist.c src/netdns.c src/viz.c src/comp.c src/netdpatch.c"
"$CC" --target=aarch64-linux-android$ANDROID_API --sysroot="$SYS" \
	-O2 -Wall -Wextra -Wno-unused-parameter -static \
	-Isrc -Ibpf $SRC -o "$OUT/bin/netgated"
"$NDK/bin/llvm-strip" "$OUT/bin/netgated"


echo "== stage module =="
cp module.prop customize.sh service.sh post-fs-data.sh autostart.sh action.sh uninstall.sh system.prop sepolicy.rule "$OUT/"
cp scripts/*.sh "$OUT/scripts/"
cp config/*.json config/*.sh config/*.conf "$OUT/config/" 2>/dev/null || true
cp webroot/* "$OUT/webroot/"
# Magisk installs a module through its update-binary (KernelSU ignores it)
mkdir -p "$OUT/META-INF/com/google/android"
cp META-INF/com/google/android/update-binary META-INF/com/google/android/updater-script \
	"$OUT/META-INF/com/google/android/"

VERSION="$(grep '^version=' "module.prop" | cut -d= -f2)"
STAMP="$(date -u +%Y%m%d%H%M)"
python3 pack_zip.py "${VERSION}-${STAMP}"

echo "done: ./netgate-ksu_${VERSION}-${STAMP}.zip"
