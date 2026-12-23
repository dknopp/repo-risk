"""The template every deep_scan step follows: the on/off switch, the per-step guard and the partial results."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import ClassVar

from repo_risk.core import Status, log
from repo_risk.deep.scan.context import Deep, DeepContext
from repo_risk.tools import SELF_DEFINED_TOOL, Results, RunContext, SandboxedTool, SelfDefinedTool


class ScanStep(ABC):
    """One deep_scan step. Its payload holds the keys it adds under deep_scan.json `tools`.

    A disabled step is SKIPPED with nothing in its payload. A step that raises is recorded as an error (the
    same text and log line deep_scan has always used) and keeps whatever payload it set before failing.
    """

    name: str
    label: ClassVar[str]  # the step's name in error messages and log lines
    config_key: ClassVar[str | None]  # its deep.tools switch; None: scan() decides what runs

    @property
    def schema(self) -> str:
        """The payload's schema, under schemas/."""
        return f"deep/{self.name}.schema.json"

    @property
    @abstractmethod
    def results_tool(self) -> str:
        """The program name recorded as Results.tool."""

    def enabled(self, deep: Deep) -> bool:
        """Whether the step runs at all."""
        return self.config_key is None or deep.enabled(self.config_key)

    @abstractmethod
    def scan(self, deep: Deep, results: Results) -> None:
        """Run the step's tools and put their summaries in results.payload."""

    def run(self, context: RunContext) -> Results:
        """Run the step inside the per-step guard."""
        if not isinstance(context, DeepContext):
            raise TypeError(f"{self.name}: a deep_scan step needs a DeepContext")
        results = Results(check=self.name, tool=self.results_tool)
        if not self.enabled(context.deep):
            return results.finish(Status.SKIPPED)
        try:
            self.scan(context.deep, results)
        except Exception as error:  # noqa: BLE001 - per-step guard: one failing scanner is recorded, never ends the run
            results.errors.append(f"{self.label}: {type(error).__name__}: {error}"[:400])
            log(f"deep_scan: {self.label} failed: {error}")
            return results.finish(Status.ERROR)
        return results if results.finished else results.finish(Status.OK)


class SandboxedStep(ScanStep, SandboxedTool):
    """A step that runs pinned open-source programs in the sandbox."""

    @property
    def results_tool(self) -> str:
        """The step's programs, joined with "+"."""
        return "+".join(self.programs)


class SelfDefinedStep(ScanStep, SelfDefinedTool):
    """A step whose logic is repo-risk's own (it still runs in the sandbox)."""

    @property
    def results_tool(self) -> str:
        """repo-risk itself."""
        return SELF_DEFINED_TOOL
