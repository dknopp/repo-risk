"""Entry point of the host-tool installer; the code lives in src/repo_risk/tools/host_tools.py."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from repo_risk.tools.host_tools import main  # noqa: E402

if __name__ == "__main__":
    main()
