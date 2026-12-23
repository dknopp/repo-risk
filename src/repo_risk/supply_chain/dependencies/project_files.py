"""Walk a source tree and hand each known project file to its reader."""

from __future__ import annotations

import tomllib
from collections.abc import Mapping
from pathlib import Path, PurePosixPath

from repo_risk.core import read_text, walk_files
from repo_risk.supply_chain.dependencies.constants import SKIP_DIRS
from repo_risk.supply_chain.dependencies.model import ProjectFacts
from repo_risk.supply_chain.dependencies.readers import ProjectFileReader


def read_project_files(src: Path, readers: Mapping[str, ProjectFileReader]) -> ProjectFacts:
    """Facts from every file whose name has a reader; unreadable files become errors."""
    facts = ProjectFacts()
    if not src.is_dir():
        return facts
    for rel in walk_files(src, skip_dirs=SKIP_DIRS):
        reader = readers.get(PurePosixPath(rel).name)
        if reader is None:
            continue
        try:
            reader(rel, read_text(src / rel), facts)
        except (ValueError, tomllib.TOMLDecodeError, OSError) as error:
            facts.errors.append(f"{rel}: {type(error).__name__}: {error}"[:300])
    return facts
