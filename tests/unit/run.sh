#!/usr/bin/env bash
# Host unit tests: build with the host compiler, run, and validate every
# API reply dumped by test_core as strict JSON.
set -euo pipefail
cd "$(dirname "$0")"
ROOT=$(cd ../.. && pwd)
OUT=${OUT:-$ROOT/tests/unit/out}
rm -rf "$OUT"
mkdir -p "$OUT"
CC=${CC:-cc}
CFLAGS="-D_GNU_SOURCE -O1 -g -Wall -Wextra -Wno-unused-parameter -Wno-sign-compare -Wno-missing-field-initializers -fsanitize=address,undefined -fno-omit-frame-pointer"

SRC_CORE="$ROOT/src/pol.c $ROOT/src/plane.c $ROOT/src/dns.c $ROOT/src/mon.c \
  $ROOT/src/hist.c $ROOT/src/fw.c $ROOT/src/route.c $ROOT/src/json.c $ROOT/src/util.c \
  $ROOT/src/persist.c $ROOT/src/netdns.c $ROOT/src/viz.c $ROOT/src/comp.c \
  $ROOT/src/netdpatch.c"

# the programs share nothing: built and run side by side, printed in turn
COMP=$OUT/comp
OWN=$OUT/owner
NETD=$OUT/netd
mkdir -p "$COMP" "$OWN" "$NETD"
pids=()
bg() { local n=$1; shift; { "$@"; } >"$OUT/$n.txt" 2>&1 & pids+=("$n:$!"); }
wait_all() {
  local e ok=0
  for e in "${pids[@]}"; do
    wait "${e#*:}" || ok=1
    echo "== ${e%%:*} =="; cat "$OUT/${e%%:*}.txt"
  done
  pids=()
  return $ok
}

bg build_core $CC $CFLAGS -I"$ROOT/src" -I"$ROOT/bpf" -I. \
  -DNG_RUNDIR="\"$OUT\"" -DNG_PACKAGES_LIST="\"$ROOT/tests/unit/packages.list\"" \
  test_core.c fake_bp.c stubs.c $SRC_CORE -o "$OUT/test_core"
bg build_comp $CC $CFLAGS -I"$ROOT/src" -I"$ROOT/bpf" -I. \
  -DNG_RUNDIR="\"$COMP\"" -DNG_PACKAGES_LIST="\"$ROOT/tests/ui/packages.list\"" \
  -DNG_SH='"/bin/sh"' -DNG_CONTENT="\"$COMP/content\"" -DNG_WEBUI_CMD="\"echo opened >> $COMP/webui.log\"" \
  -DNG_ANSWERS="\"$COMP/answers\"" -DNG_PROC="\"$COMP/proc\"" -DNG_TOPAPP="\"$COMP/top-app\"" \
  test_comp.c fake_bp.c stubs.c $SRC_CORE -o "$OUT/test_comp"
bg build_owner $CC $CFLAGS -I"$ROOT/src" -I"$ROOT/bpf" -I. \
  -DNG_RUNDIR="\"$OWN\"" -DNG_PACKAGES_LIST="\"$OWN/packages.list\"" \
  test_owner.c fake_bp.c stubs.c $SRC_CORE -o "$OUT/test_owner"
bg build_netd $CC $CFLAGS -I"$ROOT/src" -I"$ROOT/bpf" -I. \
  -DNG_RUNDIR="\"$NETD\"" -DNG_PACKAGES_LIST="\"$NETD/packages.list\"" \
  test_netd.c fake_bp.c stubs.c $SRC_CORE -o "$OUT/test_netd"
bg build_bpf $CC $CFLAGS -I"$ROOT/bpf" test_bpf.c -o "$OUT/test_bpf"
bg build_attach $CC $CFLAGS -I"$ROOT/src" -I"$ROOT/bpf" test_attach.c -o "$OUT/test_attach"
wait_all || { echo "UNIT TESTS FAILED (build)"; exit 1; }

rc=0
bg test_bpf "$OUT/test_bpf"
bg test_attach "$OUT/test_attach"
bg test_comp "$OUT/test_comp" "$COMP"
bg test_owner "$OUT/test_owner" "$OWN"
bg test_netd "$OUT/test_netd" "$NETD"
bg test_core "$OUT/test_core" "$OUT"
wait_all || rc=1

echo "== JSON validity =="
python3 - "$OUT" <<'EOF' || rc=1
import json, pathlib, sys
bad = 0
files = sorted(pathlib.Path(sys.argv[1]).rglob("api_*.json"))
for p in files:
    try:
        json.loads(p.read_text())
    except Exception as e:
        bad += 1
        print(f"  FAIL {p.name}: {e}")
print(f"{len(files)} replies, {bad} invalid")
sys.exit(1 if bad or not files else 0)
EOF
echo "== WebUI files served over HTTP =="
python3 - "$ROOT" <<'EOF' || rc=1
# the loopback HTTP fallback serves a fixed list (src/api.c statics[]):
# every file in webroot/ must be on it, or the page breaks in a browser only
import pathlib, re, sys
root = pathlib.Path(sys.argv[1])
served = set(re.findall(r'\{ "/([^"]+)", "[^"]+", "[^"]+" \}', (root / "src/api.c").read_text()))
missing = sorted(p.name for p in (root / "webroot").iterdir() if p.is_file() and p.name not in served)
print(f"{len(served)} served, missing: {missing or 'none'}")
sys.exit(1 if missing else 0)
EOF
[ "$rc" = 0 ] && echo "ALL UNIT TESTS PASSED" || echo "UNIT TESTS FAILED"
exit $rc
