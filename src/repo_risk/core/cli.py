"""Command-line entry helpers for the collectors."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable
from typing import Any

from repo_risk.core.logs import log
from repo_risk.core.run import Run


def run_from_argv(description: str) -> Run:
    """Parse the command line (one run directory) and return the run, its directories created."""
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("run_dir", help="run directory created by acquire.py")
    args = parser.parse_args()
    return Run.create(args.run_dir)


def main_guard(func: Callable[[], Any]) -> Callable[[], None]:
    """Wrap a collector main so an unexpected crash still leaves a status record."""

    def wrapper() -> None:
        try:
            func()
        except SystemExit:
            raise
        except Exception as error:  # noqa: BLE001 - any crash becomes a status record, not a traceback
            log(f"collector crashed: {type(error).__name__}: {error}")
            sys.exit(3)

    return wrapper
