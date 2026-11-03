#!/usr/bin/env python3
"""patch_netd.py — same-length netd format-string neutralization.

Corrupts only the three templates through which Honor/stock netd links its
firewall chains into ip[6]tables OUTPUT, so every link attempt fails through
netd's own checked error path. All other netd behaviour (resolver, per-uid
routing, accounting) is untouched. Asserted occurrence counts make ROM drift
fail the build loudly; the module then runs in watchdog-only mode.

  '-I OUTPUT -j %s'              -> '-X OUTPUT -j %s'
  '-I OUTPUT -j honor_firewall'  -> '-X OUTPUT -j honor_firewall'
  '%s OUTPUT -j %s'              -> '%s OUTPUT -J %s'
"""
import hashlib
import sys

PATCHES = [
    (b"-I OUTPUT -j %s", b"-X OUTPUT -j %s"),
    (b"-I OUTPUT -j honor_firewall", b"-X OUTPUT -j honor_firewall"),
    (b"%s OUTPUT -j %s", b"%s OUTPUT -J %s"),
]


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: patch_netd.py IN OUT", file=sys.stderr)
        return 2
    src, dst = sys.argv[1], sys.argv[2]
    data = open(src, "rb").read()
    print(f"input sha256 {hashlib.sha256(data).hexdigest()} size {len(data)}")
    for pat, rep in PATCHES:
        assert len(pat) == len(rep), "same-length required"
        n = data.count(pat)
        if n != 1:
            print(f"ASSERT FAIL: {pat!r} occurs {n} times (want 1) — "
                  f"ROM drift; skip overlay", file=sys.stderr)
            return 1
        data = data.replace(pat, rep)
        assert data.count(rep) == 1
    open(dst, "wb").write(data)
    print(f"patched netd written to {dst} ({len(data)} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
