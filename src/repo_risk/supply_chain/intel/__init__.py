"""The intel check. The command-line entry point is repo_risk.supply_chain.intel.cli."""

from __future__ import annotations

from repo_risk.supply_chain.intel.osv import cvss3_score, severity_label, summarize_vuln
from repo_risk.supply_chain.intel.tool import IntelTool

__all__ = ["IntelTool", "cvss3_score", "severity_label", "summarize_vuln"]
