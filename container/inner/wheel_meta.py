"""Unpack only the *.dist-info metadata of downloaded wheels, so SBOM tools can catalog them.

Runs inside a no-network sandbox container. Wheels are untrusted zip files: only members that
sit directly inside a top-level "<name>.dist-info/" directory are extracted, never code; names
with "..", absolute paths, backslashes or drive letters are skipped; each member is capped in
size; and the total is capped. Nothing is executed.

Usage: python -I wheel_meta.py <wheel_dir> <out_dir>
Prints one JSON object: {"wheels": n, "dist_info_dirs": n, "files": n, "skipped": [...]}
"""
import json
import os
import re
import sys
import zipfile

MAX_MEMBER = 8 << 20
MAX_TOTAL = 256 << 20
SAFE = re.compile(r"[A-Za-z0-9._+-]+\.dist-info/[A-Za-z0-9._+-]+(/[A-Za-z0-9._+-]+)*")


def main(src: str, out: str) -> dict:
    os.makedirs(out, exist_ok=True)
    stats = {"wheels": 0, "dist_info_dirs": 0, "files": 0, "skipped": []}
    total = 0
    dirs = set()
    for fn in sorted(os.listdir(src)):
        if not fn.endswith(".whl"):
            continue
        stats["wheels"] += 1
        try:
            z = zipfile.ZipFile(os.path.join(src, fn))
        except (zipfile.BadZipFile, OSError) as e:
            stats["skipped"].append({"wheel": fn, "reason": f"unreadable: {e}"[:200]})
            continue
        with z:
            for info in z.infolist():
                n = info.filename
                if info.is_dir() or not n.split("/", 1)[0].endswith(".dist-info"):
                    continue
                if not SAFE.fullmatch(n) or ".." in n.split("/"):
                    stats["skipped"].append({"wheel": fn, "member": n[:200], "reason": "unsafe name"})
                    continue
                if info.file_size > MAX_MEMBER or total + info.file_size > MAX_TOTAL:
                    stats["skipped"].append({"wheel": fn, "member": n[:200], "reason": "too large"})
                    continue
                try:
                    with z.open(info) as r:
                        data = r.read(MAX_MEMBER + 1)
                except Exception as e:  # noqa: BLE001 - corrupt member
                    stats["skipped"].append({"wheel": fn, "member": n[:200], "reason": f"unreadable: {e}"[:200]})
                    continue
                if len(data) > MAX_MEMBER:  # header lied about the size
                    stats["skipped"].append({"wheel": fn, "member": n[:200], "reason": "too large"})
                    continue
                dest = os.path.join(out, *n.split("/"))
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                with open(dest, "wb") as w:
                    w.write(data)
                total += len(data)
                stats["files"] += 1
                dirs.add(n.split("/", 1)[0])
    stats["dist_info_dirs"] = len(dirs)
    stats["skipped"] = stats["skipped"][:50]
    return stats


if __name__ == "__main__":
    print(json.dumps(main(sys.argv[1], sys.argv[2])))
