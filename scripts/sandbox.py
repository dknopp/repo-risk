"""Entry point of the deep-mode container sandbox; the code lives in src/repo_risk/deep/sandbox."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from repo_risk.deep.sandbox import (  # noqa: E402
    CONTAINER_DIR,
    IMAGES,
    Sandbox,
    SandboxError,
    build_inputs_digest,
    detect_engine,
    load_images,
    read_egress_log,
)
from repo_risk.deep.sandbox.cli import main  # noqa: E402

# re-exported until #10 (scripts/collect.py imports detect_engine from here)
__all__ = [
    "CONTAINER_DIR",
    "IMAGES",
    "Sandbox",
    "SandboxError",
    "build_inputs_digest",
    "detect_engine",
    "load_images",
    "main",
    "read_egress_log",
]

if __name__ == "__main__":
    main()
