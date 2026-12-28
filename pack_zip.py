#!/usr/bin/env python3
"""pack_zip.py — assemble the netgate-ksu module zip (KernelSU / Magisk) from out/."""
import os
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "out"
ZIP = ROOT / f"netgate-ksu_{sys.argv[1]}.zip"

EXEC = {
    "service.sh", "post-fs-data.sh", "autostart.sh", "action.sh", "uninstall.sh", "customize.sh",
    "common.sh", "mount_netgate.sh", "unmount_netgate.sh", "apply_netgate.sh",
    "restore_network.sh", "status.sh", "netgated",
}


def walk():
    files = []
    for dirpath, _, names in os.walk(OUT):
        for n in names:
            p = Path(dirpath) / n
            r = p.relative_to(OUT)
            if str(r) == ZIP.name or r.parts[0] == "tests":
                continue           # test helpers never ship in the module
            files.append(r)
    return sorted(files)


def main() -> int:
    if not OUT.is_dir():
        print("run build.sh first", file=sys.stderr)
        return 1
    needed = ["module.prop", "customize.sh", "system.prop", "sepolicy.rule", "service.sh",
              "post-fs-data.sh", "META-INF/com/google/android/update-binary", "bin/netgated",
              "bpf/netgate.bpf.o", "config/policy.json", "webroot/index.html",
              "companion/netgate-companion.apk"]
    have = {str(f) for f in walk()}
    miss = [n for n in needed if n not in have]
    if miss:
        print("missing:", *miss, sep="\n  ", file=sys.stderr)
        return 1
    with zipfile.ZipFile(ZIP, "w", zipfile.ZIP_DEFLATED) as zf:
        # module.prop first, customize.sh last (KSU installer convention)
        order = [f for f in walk() if str(f) not in ("module.prop", "customize.sh")]
        for rel0 in ["module.prop"] + order + ["customize.sh"]:
            rel = str(rel0)
            mode = 0o100755 if Path(rel).name in EXEC or rel.endswith(".sh") or rel.endswith("/netgated") else 0o100644
            zi = zipfile.ZipInfo(rel)
            zi.external_attr = mode << 16
            zi.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(zi, (OUT / rel).read_bytes())
    print(f"packed {ZIP} ({ZIP.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
