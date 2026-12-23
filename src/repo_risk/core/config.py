"""The default config, overlaid with the user's settings."""

from __future__ import annotations

import copy
import json
import os

from repo_risk.core.logs import log
from repo_risk.core.paths import DEFAULT_CONFIG, USER_CONFIG


def _deep_merge(base: dict, over: dict) -> dict:
    merged = copy.deepcopy(base)
    for key, value in over.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def load_config() -> dict:
    """The default config, overlaid with the user's config and REPO_RISK_* environment overrides."""
    config = json.loads(DEFAULT_CONFIG.read_text(encoding="utf-8"))
    if USER_CONFIG.is_file():
        try:
            config = _deep_merge(config, json.loads(USER_CONFIG.read_text(encoding="utf-8")))
        except (OSError, ValueError) as error:
            log(f"warning: ignoring unreadable {USER_CONFIG}: {error}")
    mode = os.environ.get("REPO_RISK_MODE")
    if mode in ("auto", "deep", "lite"):
        config["mode"] = mode
    engine = os.environ.get("REPO_RISK_FORENSICS_ENGINE")
    if engine in ("auto", "native", "repo-forensics"):
        config["forensics_engine"] = engine
    return {key: value for key, value in config.items() if not key.startswith("_")}
