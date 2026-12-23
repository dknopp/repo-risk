"""The Tool interface every check implements, and the Results record it returns."""

from __future__ import annotations

from repo_risk.tools.base import ExternalTool, Mode, RunContext, SelfDefinedTool, Tool, ToolGroup
from repo_risk.tools.collect_stages import DEFAULT_COLLECT_TIMEOUT, CollectorSpec, CollectStage
from repo_risk.tools.results import SELF_DEFINED_TOOL, Finding, Location, Results, Severity
from repo_risk.tools.sandboxed import SandboxedTool
from repo_risk.tools.sources import (
    ContainerImage,
    HostToolsEntry,
    ToolSource,
    ToolUnavailableError,
    UserInstalled,
    UvLockPackage,
)
from repo_risk.tools.spdx import License

__all__ = [
    "DEFAULT_COLLECT_TIMEOUT",
    "SELF_DEFINED_TOOL",
    "CollectStage",
    "CollectorSpec",
    "ContainerImage",
    "ExternalTool",
    "Finding",
    "HostToolsEntry",
    "License",
    "Location",
    "Mode",
    "Results",
    "RunContext",
    "SandboxedTool",
    "SelfDefinedTool",
    "Severity",
    "Tool",
    "ToolGroup",
    "ToolSource",
    "ToolUnavailableError",
    "UserInstalled",
    "UvLockPackage",
]
