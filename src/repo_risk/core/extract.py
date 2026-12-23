"""Safe extraction of tar and zip archives as plain data.

Standard library only. Nothing extracted is ever executed: links, devices and FIFOs are
skipped, unsafe paths are refused, and no permission bits are applied.
"""

from __future__ import annotations

import os
import re
import shutil
import tarfile
import zipfile
from pathlib import Path
from typing import IO

from repo_risk.core.files import long_path

WINDOWS_RESERVED = {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(1, 10)), *(f"lpt{i}" for i in range(1, 10))}
_BAD_CHARS = re.compile(r'[<>:"|?*\x00-\x1f]')
# Longest path Windows accepts, even with the \\?\ prefix
WINDOWS_MAX_PATH = 32000
_MODE_TYPE_MASK = 0o170000
_MODE_SYMLINK = 0o120000
REPORT_LIST_LIMIT = 500


def _safe_rel(name: str, strip_components: int) -> str | None:
    name = name.replace("\\", "/")
    parts = [part for part in name.split("/") if part not in ("", ".")]
    if strip_components:
        parts = parts[strip_components:]
    if not parts or any(part == ".." for part in parts) or name.startswith("/") or re.match(r"^[A-Za-z]:", name):
        return None
    if os.name == "nt":
        for part in parts:
            stem = part.split(".")[0].lower()
            if stem in WINDOWS_RESERVED or _BAD_CHARS.search(part) or part.endswith((" ", ".")):
                return None
    return "/".join(parts)


class _Extractor:
    """Writes archive members under dest within the file-count and byte limits, recording what it skips."""

    def __init__(self, dest: Path, max_total_bytes: int, max_files: int) -> None:
        self.dest = dest.resolve()
        self.max_total_bytes = max_total_bytes
        self.max_files = max_files
        self.report = {
            "files": 0,
            "bytes": 0,
            "skipped_links": [],
            "skipped_unsafe": [],
            "skipped_special": [],
            "truncated": False,
        }

    def _target(self, rel: str) -> Path | None:
        full = (self.dest / rel).resolve()
        if full != self.dest and not full.is_relative_to(self.dest):
            return None
        if os.name == "nt" and len(str(full)) > WINDOWS_MAX_PATH:
            return None
        return full

    def write(self, rel: str, source: IO[bytes], size: int) -> bool:
        """Write one member; False once a limit is reached and extraction must stop."""
        report = self.report
        if report["files"] >= self.max_files or report["bytes"] + size > self.max_total_bytes:
            report["truncated"] = True
            return False
        full = self._target(rel)
        if full is None:
            report["skipped_unsafe"].append(rel)
            return True
        full.parent.mkdir(parents=True, exist_ok=True)
        with Path(long_path(full)).open("wb") as target_file:
            shutil.copyfileobj(source, target_file, 1 << 20)
        report["files"] += 1
        report["bytes"] += size
        return True

    def extract_zip(self, archive: str | Path, strip_components: int) -> None:
        """Extract the regular files of a zip archive."""
        with zipfile.ZipFile(archive) as zip_file:
            for member in zip_file.infolist():
                if member.is_dir():
                    continue
                mode = (member.external_attr >> 16) & _MODE_TYPE_MASK
                rel = _safe_rel(member.filename, strip_components)
                if rel is None:
                    self.report["skipped_unsafe"].append(member.filename)
                    continue
                if mode == _MODE_SYMLINK:
                    self.report["skipped_links"].append(rel)
                    continue
                if not self._write_zip_member(zip_file, member, rel):
                    break

    def _write_zip_member(self, zip_file: zipfile.ZipFile, member: zipfile.ZipInfo, rel: str) -> bool:
        with zip_file.open(member) as source:
            return self.write(rel, source, member.file_size)

    def extract_tar(self, archive: str | Path, strip_components: int) -> None:
        """Extract the regular files of a (compressed) tar archive."""
        with tarfile.open(archive, "r:*") as tar:
            for member in tar:
                rel = _safe_rel(member.name, strip_components)
                if member.isdir():
                    continue
                if rel is None:
                    self.report["skipped_unsafe"].append(member.name)
                    continue
                if member.issym() or member.islnk():
                    self.report["skipped_links"].append(f"{rel} -> {member.linkname}")
                    continue
                if not member.isfile():
                    self.report["skipped_special"].append(rel)
                    continue
                source = tar.extractfile(member)
                if source is None:
                    continue
                if not self.write(rel, source, member.size):
                    break


def safe_extract(
    archive: str | Path,
    dest: str | Path,
    *,
    strip_components: int = 0,
    max_total_bytes: int = 2 << 30,
    max_files: int = 200_000,
) -> dict:
    """Extract tar(.gz) or zip as plain data.

    Regular files only: symlinks, hardlinks, devices and FIFOs are skipped and recorded.
    Absolute paths, '..' traversal and (on Windows) reserved names are refused.
    No permission bits are applied, so nothing extracted is marked executable.
    """
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    extractor = _Extractor(dest, max_total_bytes, max_files)
    if zipfile.is_zipfile(archive):
        extractor.extract_zip(archive, strip_components)
    else:
        extractor.extract_tar(archive, strip_components)
    report = extractor.report
    for key in ("skipped_links", "skipped_unsafe", "skipped_special"):
        report[key] = report[key][:REPORT_LIST_LIMIT]
    return report
