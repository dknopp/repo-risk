"""Unpack only the *.dist-info metadata of downloaded wheels, so SBOM tools can catalog them.

Runs inside a no-network sandbox container. Wheels are untrusted zip files: only members that
sit directly inside a top-level "<name>.dist-info/" directory are extracted, never code; names
with "..", absolute paths, backslashes or drive letters are skipped; each member is capped in
size; and the total is capped. Nothing is executed.

Usage: python -I wheel_meta.py <wheel_dir> <out_dir>
Prints one JSON object: {"wheels": n, "dist_info_dirs": n, "files": n, "skipped": [...]}
"""

import argparse
import json
import re
import zipfile
from pathlib import Path

MAX_MEMBER = 8 << 20
MAX_TOTAL = 256 << 20
SAFE = re.compile(r"[A-Za-z0-9._+-]+\.dist-info/[A-Za-z0-9._+-]+(/[A-Za-z0-9._+-]+)*")


class _Extraction:
    """Running totals of one extraction."""

    def __init__(self, out: Path) -> None:
        self.out = out
        self.stats = {"wheels": 0, "dist_info_dirs": 0, "files": 0, "skipped": []}
        self.total = 0
        self.dirs: set = set()

    def skip(self, wheel: str, member: str, reason: str) -> None:
        """Record a member that was not extracted."""
        self.stats["skipped"].append({"wheel": wheel, "member": member[:200], "reason": reason})

    def member(self, wheel: str, archive: zipfile.ZipFile, entry: zipfile.ZipInfo) -> None:
        """Extract one member if it is safe dist-info metadata within the size caps."""
        name = entry.filename
        if entry.is_dir() or not name.split("/", 1)[0].endswith(".dist-info"):
            return
        if not SAFE.fullmatch(name) or ".." in name.split("/"):
            self.skip(wheel, name, "unsafe name")
            return
        if entry.file_size > MAX_MEMBER or self.total + entry.file_size > MAX_TOTAL:
            self.skip(wheel, name, "too large")
            return
        try:
            with archive.open(entry) as member:
                content = member.read(MAX_MEMBER + 1)
        except Exception as error:  # noqa: BLE001 - corrupt or hostile member: zlib.error, NotImplementedError, RuntimeError (encrypted), EOFError and more
            self.skip(wheel, name, f"unreadable: {error}"[:200])
            return
        if len(content) > MAX_MEMBER:  # header lied about the size
            self.skip(wheel, name, "too large")
            return
        dest = self.out.joinpath(*name.split("/"))
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(content)
        self.total += len(content)
        self.stats["files"] += 1
        self.dirs.add(name.split("/", 1)[0])


def main(src: str, out: str) -> dict:
    """Extract the dist-info metadata of every wheel in src into out; return the statistics."""
    out_dir = Path(out)
    out_dir.mkdir(parents=True, exist_ok=True)
    extraction = _Extraction(out_dir)
    stats = extraction.stats
    for wheel in sorted(path.name for path in Path(src).iterdir()):
        if not wheel.endswith(".whl"):
            continue
        stats["wheels"] += 1
        try:
            archive = zipfile.ZipFile(Path(src) / wheel)
        except (zipfile.BadZipFile, OSError) as error:
            stats["skipped"].append({"wheel": wheel, "reason": f"unreadable: {error}"[:200]})
            continue
        with archive:
            for entry in archive.infolist():
                extraction.member(wheel, archive, entry)
    stats["dist_info_dirs"] = len(extraction.dirs)
    stats["skipped"] = stats["skipped"][:50]
    return stats


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Unpack only the dist-info metadata of downloaded wheels.")
    parser.add_argument("wheel_dir")
    parser.add_argument("out_dir")
    args = parser.parse_args()
    print(json.dumps(main(args.wheel_dir, args.out_dir)))
