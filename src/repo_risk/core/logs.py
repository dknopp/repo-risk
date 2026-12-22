"""Logging to stderr, and calls that log a failure instead of raising."""

from __future__ import annotations

import logging
import sys
from collections.abc import Callable
from typing import Any

LOGGER = logging.getLogger("repo-risk")
if not LOGGER.handlers:
    _handler = logging.StreamHandler(sys.stderr)
    _handler.setFormatter(logging.Formatter("[repo-risk] %(message)s"))
    LOGGER.addHandler(_handler)
    LOGGER.setLevel(logging.INFO)
    LOGGER.propagate = False


def log(message: str) -> None:
    """Log a progress or warning line to stderr."""
    LOGGER.info(message)


def safe_call(
    func: Callable[..., Any],
    *args: Any,
    default: Any = None,
    errors: list | None = None,
    label: str = "",
    **kwargs: Any,
) -> Any:
    """Call func, record failure instead of raising. Missing data means 'unassessable', never 'risky'."""
    try:
        return func(*args, **kwargs)
    except Exception as error:  # noqa: BLE001 - collectors must never crash the run
        message = f"{label or getattr(func, '__name__', 'call')}: {type(error).__name__}: {error}"
        log("unavailable -> " + message[:300])
        if errors is not None:
            errors.append(message[:500])
        return default
