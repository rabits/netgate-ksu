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
  $ROOT/src/persist.c $ROOT/src/netdns.c $ROOT/src/viz.c"

echo "== build =="
$CC $CFLAGS -I"$ROOT/src" -I"$ROOT/bpf" -I. \
  -DNG_RUNDIR="\"$OUT\"" -DNG_PACKAGES_LIST="\"$ROOT/tests/unit/packages.list\"" \
  test_core.c fake_bp.c stubs.c $SRC_CORE -o "$OUT/test_core"
$CC $CFLAGS -I"$ROOT/bpf" test_bpf.c -o "$OUT/test_bpf"
$CC $CFLAGS -I"$ROOT/src" -I"$ROOT/bpf" test_attach.c -o "$OUT/test_attach"

rc=0
echo "== test_bpf =="
"$OUT/test_bpf" || rc=1
echo "== test_attach =="
"$OUT/test_attach" || rc=1
echo "== test_core =="
"$OUT/test_core" "$OUT" || rc=1

echo "== JSON validity =="
python3 - "$OUT" <<'EOF' || rc=1
import json, pathlib, sys
bad = 0
files = sorted(pathlib.Path(sys.argv[1]).glob("api_*.json"))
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
