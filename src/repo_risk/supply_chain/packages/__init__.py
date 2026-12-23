"""The packages check. The command-line entry point is repo_risk.supply_chain.packages.cli."""

from __future__ import annotations

from repo_risk.supply_chain.packages.depsdev import norm_repo, registry_repo_url
from repo_risk.supply_chain.packages.tool import PackagesTool

__all__ = ["PackagesTool", "norm_repo", "registry_repo_url"]
