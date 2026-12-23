"""The Tool interface every check implements, and the Results record it returns."""

from __future__ import annotations

from repo_risk.tools.base import ExternalTool, Mode, RunContext, SelfDefinedTool, Tool, ToolGroup
from repo_risk.tools.results import SELF_DEFINED_TOOL, Finding, Location, Results, Severity
from repo_risk.tools.sources import HostToolsEntry, ToolSource, ToolUnavailableError, UserInstalled, UvLockPackage
from repo_risk.tools.spdx import License

__all__ = [
    "SELF_DEFINED_TOOL",
    "ExternalTool",
    "Finding",
    "HostToolsEntry",
    "License",
    "Location",
    "Mode",
    "Results",
    "RunContext",
    "SelfDefinedTool",
    "Severity",
    "Tool",
    "ToolGroup",
    "ToolSource",
    "ToolUnavailableError",
    "UserInstalled",
    "UvLockPackage",
]
