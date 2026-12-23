"""Where the plugin and the user's config live."""

from __future__ import annotations

from pathlib import Path

PLUGIN_ROOT = Path(__file__).resolve().parents[3]
SCHEMA_DIR = PLUGIN_ROOT / "schemas"
DEFAULT_CONFIG = PLUGIN_ROOT / "config" / "default-config.json"
USER_CONFIG = Path.home() / ".repo-risk" / "config.json"
