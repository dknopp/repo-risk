"""Run the dependencies collector: python -I scripts/dependencies <run_dir>."""

import sys
from pathlib import Path

# -I does not put the package on sys.path: add src/
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent / "src"))

from repo_risk.supply_chain.dependencies.cli import main  # noqa: E402

if __name__ == "__main__":
    main()
