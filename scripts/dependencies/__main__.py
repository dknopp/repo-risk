"""Run the dependencies collector: python -I scripts/dependencies <run_dir>."""

import sys
from pathlib import Path

# -I does not put the script's directory on sys.path: add scripts/ so `common` and this package import
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from dependencies.collector import main  # noqa: E402

main()
