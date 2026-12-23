"""Walk the extracted source tree (data only) and collect inventory facts and pattern leads."""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path, PurePosixPath
from typing import Any

from repo_risk.core import is_binary_bytes, long_path, read_text, walk_files
from repo_risk.source.inventory.constants import (
    AGENT_FILES,
    BIN_EXT,
    BUILD_FILES,
    HIDDEN_UNICODE,
    INSTALL_SCRIPT_FILES,
    LARGE_FILE,
    LEAD_CAP,
    LONG_LINE,
    MAGIC,
    MATCH_CHARS,
    MAX_LARGE,
    MAX_LIST,
    MAX_MINIFIED,
    MAX_SCANNED_FILE,
    MAX_TOP_EXTENSIONS,
    MINIFIED_EXT,
    NOISY_CAP,
    NOISY_PATTERNS,
    NOTES,
    PATTERNS,
    SCAN_LINE_LIMIT,
    TEST_DIR,
    TEXT_EXT_SKIP,
)

COMPILED = [(pattern_id, description, re.compile(pattern, re.I)) for pattern_id, description, pattern in PATTERNS]


def scan_text(rel: str, text: str, leads: list, hidden: list) -> int:
    """Add pattern leads and hidden-Unicode lines of one file; return its number of very long lines."""
    lines = text.splitlines()
    long_lines = sum(1 for line in lines if len(line) > LONG_LINE)
    for number, line in enumerate(lines, 1):
        if HIDDEN_UNICODE.search(line):
            chars = sorted({f"U+{ord(char):04X}" for char in HIDDEN_UNICODE.findall(line)})
            hidden.append({"path": rel, "line": number, "chars": chars})
        scanned = line[:SCAN_LINE_LIMIT]
        for pattern_id, description, pattern in COMPILED:
            if pattern_id == "install_time_network" and not INSTALL_SCRIPT_FILES.search(rel):
                continue
            match = pattern.search(scanned)
            if match:
                leads.append(
                    {
                        "pattern": pattern_id,
                        "description": description,
                        "path": rel,
                        "line": number,
                        "match": match.group(0)[:MATCH_CHARS],
                    }
                )
    return long_lines


class SourceTree:
    """What the walk over the source tree found."""

    def __init__(self) -> None:
        self.ext_counts: Counter = Counter()
        self.total_bytes = 0
        self.files = 0
        self.binaries: list = []
        self.large: list = []
        self.agent_files: list = []
        self.build_files: list = []
        self.minified: list = []
        self.leads: list = []
        self.hidden: list = []

    def add(self, src: Path, rel: str) -> None:
        """Inventory one file."""
        full = src / rel
        try:
            size = Path(long_path(full)).stat().st_size
        except OSError:
            return
        self.files += 1
        self.total_bytes += size
        ext = PurePosixPath(rel).suffix.lower()
        self.ext_counts[ext or "(none)"] += 1
        if AGENT_FILES.search(rel):
            self.agent_files.append(rel)
        if BUILD_FILES.search(rel):
            self.build_files.append(rel)
        if size > LARGE_FILE:
            self.large.append({"path": rel, "bytes": size})
        with Path(long_path(full)).open("rb") as source_file:
            head = source_file.read(8192)
        kind = next((name for magic, name in MAGIC if head.startswith(magic)), None)
        if kind or ext in BIN_EXT or is_binary_bytes(head):
            if ext not in TEXT_EXT_SKIP or kind:
                self.binaries.append(
                    {
                        "path": rel,
                        "bytes": size,
                        "kind": kind or ("binary" if ext not in BIN_EXT else ext),
                        "in_test_or_fixture_dir": bool(TEST_DIR.search(rel)),
                    }
                )
            return
        if ext in TEXT_EXT_SKIP or size > MAX_SCANNED_FILE:
            return
        long_lines = scan_text(rel, read_text(full), self.leads, self.hidden)
        if long_lines and ext in MINIFIED_EXT and "/dist/" not in f"/{rel}" and ".min." not in rel:
            self.minified.append({"path": rel, "long_lines": long_lines})

    def kept_leads(self) -> list:
        """Every high-signal lead; noisy ones capped per pattern."""
        kept, per_pattern = [], Counter()
        for lead in self.leads:
            cap = NOISY_CAP if lead["pattern"] in NOISY_PATTERNS else LEAD_CAP
            if per_pattern[lead["pattern"]] < cap:
                kept.append(lead)
                per_pattern[lead["pattern"]] += 1
        return kept

    def document(self) -> dict[str, Any]:
        """The payload of data/inventory.json, lists capped."""
        binaries = self.binaries
        return {
            "ok": True,
            "files": self.files,
            "bytes": self.total_bytes,
            "top_extensions": self.ext_counts.most_common(MAX_TOP_EXTENSIONS),
            "agent_instruction_files": self.agent_files[:MAX_LIST],
            "build_and_config_files": self.build_files[:MAX_LIST],
            "binary_files": binaries[:MAX_LIST],
            "binary_files_in_test_dirs": [binary for binary in binaries if binary["in_test_or_fixture_dir"]][:MAX_LIST],
            "large_files": sorted(self.large, key=lambda entry: -entry["bytes"])[:MAX_LARGE],
            "unminified_long_line_files": self.minified[:MAX_MINIFIED],
            "hidden_unicode": self.hidden[:MAX_LIST],
            "pattern_counts": dict(Counter(lead["pattern"] for lead in self.leads)),
            "leads": self.kept_leads(),
            "notes": NOTES,
        }

    def summary(self) -> str:
        """The log line, with the uncapped counts."""
        return (
            f"inventory: {self.files} files, {len(self.binaries)} binary, {len(self.leads)} leads, "
            f"{len(self.hidden)} hidden-unicode lines"
        )


def scan_tree(src: Path) -> SourceTree:
    """Inventory every file under src."""
    tree = SourceTree()
    for rel in walk_files(src):
        tree.add(Path(src), rel)
    return tree
