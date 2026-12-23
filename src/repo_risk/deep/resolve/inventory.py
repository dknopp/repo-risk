"""Seam until #6 moves the dependencies package: the inventory model and osv-scanner from scripts/dependencies."""

from __future__ import annotations

import sys

from repo_risk.core import PLUGIN_ROOT

_SCRIPTS = str(PLUGIN_ROOT / "scripts")
if _SCRIPTS not in sys.path:
    sys.path.append(_SCRIPTS)

from dependencies import Inventory, OsvScanner, PackageId, Sighting  # noqa: E402

__all__ = ["Inventory", "OsvScanner", "PackageId", "Sighting"]
