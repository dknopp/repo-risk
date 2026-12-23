"""SandboxedTool: open-source programs that run only inside the deep-mode container sandbox."""

from __future__ import annotations

from repo_risk.tools.base import Tool
from repo_risk.tools.sources import ContainerImage
from repo_risk.tools.spdx import License


class SandboxedTool(Tool):
    """One or more pinned OSS programs run in hardened containers (repo_risk.deep.sandbox).

    Always requires the sandbox, so its mode is deep. The license is the programs' common license, or None
    when they differ (see `licenses`). Subclasses implement run().
    """

    def __init__(
        self,
        name: str,
        description: str,
        long_running: bool = False,
        *,
        sources: tuple[ContainerImage, ...],
    ) -> None:
        if not sources:
            raise ValueError(f"{name}: a sandboxed tool needs at least one container program")
        licenses = {source.license for source in sources}
        common = next(iter(licenses)) if len(licenses) == 1 else None
        super().__init__(name, description, long_running=long_running, requires_sandbox=True, license=common)
        self.sources = sources

    @property
    def programs(self) -> tuple[str, ...]:
        """The programs' names, in order."""
        return tuple(source.name for source in self.sources)

    @property
    def pinned_versions(self) -> dict[str, str | None]:
        """Each program's pinned version (or its image's pin)."""
        return {source.name: source.pinned_version() for source in self.sources}

    @property
    def licenses(self) -> dict[str, License]:
        """Each program's license."""
        return {source.name: source.license for source in self.sources}
