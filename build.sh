#!/usr/bin/env bash
# build.sh — netgate-ksu: compile BPF object, daemon, patched netd, module zip.
set -euo pipefail
cd "$(dirname "$0")"

NDK=${NDK:-/opt/android/sdk/ndk/27.2.12479018/toolchains/llvm/prebuilt/linux-x86_64}
CC="$NDK/bin/clang"
SYS=$NDK/sysroot
ANDROID_API=${ANDROID_API:-33}
OUT=out
BPF_INC="-I bpf -I $SYS/usr/include/aarch64-linux-android"
# netd of the ROM the phone runs (device MagicOS 10.0.0.165 ships the same
# netd binary as the 10.0.0.168 dump; customize.sh checks the hash on-device)
ROM_NETD=${ROM_NETD:-../../UNPACKED_ROM_V5_10.0.0.168/system/system/system/bin/netd}

mkdir -p "$OUT/system/bin" "$OUT/bin" "$OUT/bpf" "$OUT/scripts" "$OUT/config" "$OUT/webroot"

echo "== bpf object =="
"$CC" --target=bpfel -D__BPF__ --sysroot="$SYS" -O2 -Wall -Werror \
	-c bpf/netgate.bpf.c -o "$OUT/bpf/netgate.bpf.o" $BPF_INC
"$CC" --target=bpfel -D__BPF__ --sysroot="$SYS" -O2 -Wall -Werror \
	-c bpf/netgate_obs.bpf.c -o "$OUT/bpf/netgate_obs.bpf.o" $BPF_INC

echo "== netgated (static aarch64) =="
SRC="src/main.c src/route.c src/util.c src/json.c src/bp.c src/plane.c src/dns.c src/pol.c src/mon.c src/hist.c src/fw.c src/radio.c src/api.c src/persist.c src/netdns.c src/viz.c"
"$CC" --target=aarch64-linux-android$ANDROID_API --sysroot="$SYS" \
	-O2 -Wall -Wextra -Wno-unused-parameter -static \
	-Isrc -Ibpf $SRC -o "$OUT/bin/netgated"
"$NDK/bin/llvm-strip" "$OUT/bin/netgated"

echo "== patched netd =="
python3 tools/patch_netd.py "$ROM_NETD" "$OUT/system/bin/netd"
# customize.sh installs the patched netd only over this exact stock binary
sha256sum "$ROM_NETD" | cut -d' ' -f1 > "$OUT/config/netd.stock.sha256"

echo "== stage module =="
cp module.prop customize.sh service.sh autostart.sh action.sh uninstall.sh system.prop "$OUT/"
cp scripts/*.sh "$OUT/scripts/"
cp config/*.json config/*.sh config/*.conf "$OUT/config/" 2>/dev/null || true
cp webroot/* "$OUT/webroot/"

VERSION="$(grep '^version=' "module.prop" | cut -d= -f2)"
STAMP="$(date -u +%Y%m%d%H%M)"
python3 pack_zip.py "${VERSION}-${STAMP}"

echo "done: ./netgate-ksu_${VERSION}-${STAMP}.zip"
