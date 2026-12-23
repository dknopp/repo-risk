"""The Tool interface: every check is a Tool that returns Results.

An ExternalTool wraps a pinned open-source program; a SelfDefinedTool is repo-risk's own logic and names
the registered decision that allows it.
"""

from __future__ import annotations

import os
import re
import subprocess
from abc import ABC, abstractmethod
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any, final

from repo_risk.core import Run, Status
from repo_risk.tools.collect_stages import CollectorSpec
from repo_risk.tools.results import Results
from repo_risk.tools.sources import ToolSource, ToolUnavailableError
from repo_risk.tools.spdx import License

# environment variables never passed to an external tool (it could use a token for online lookups)
SECRET_ENV = re.compile(r"TOKEN|SECRET|PASSWORD|KEY|CREDENTIAL|AUTH", re.I)
RAW_OUTPUT_LIMIT = 32 << 20
DEFAULT_TOOL_TIMEOUT = 600
VERSION_TIMEOUT = 30


class Mode(StrEnum):
    """Where a check runs: lite on the host, deep in the container sandbox."""

    LITE = "lite"
    DEEP = "deep"


@dataclass(frozen=True)
class RunContext:
    """What a check runs against: the run directory and the merged configuration."""

    run: Run
    config: Mapping[str, Any] = field(default_factory=dict)


def credential_free_environment() -> dict[str, str]:
    """The current environment without anything that looks like a credential."""
    return {name: value for name, value in os.environ.items() if not SECRET_ENV.search(name)}


class Tool(ABC):
    """A check: its metadata, and run() which returns its Results."""

    # how repo_risk.pipeline.collect runs this check as its own process (scripts/<script_name>.py);
    # None: collect never starts it
    collector: CollectorSpec | None = None

    def __init__(
        self,
        name: str,
        description: str,
        long_running: bool = False,
        requires_sandbox: bool = False,
        license: License | None = None,
    ) -> None:
        self.name = name
        self.description = description
        self.long_running = long_running
        self.requires_sandbox = requires_sandbox
        self.license = license

    @property
    def mode(self) -> Mode:
        """Lite only when the check is quick and needs no sandbox; deep otherwise."""
        return Mode.DEEP if self.long_running or self.requires_sandbox else Mode.LITE

    @abstractmethod
    def run(self, context: RunContext) -> Results:
        """Run the check and return its results."""


class SelfDefinedTool(Tool):
    """repo-risk's own logic.

    `decision` names the registered decision note that allows hand-written logic here, e.g.
    "docs/checks-review.md#decisions" or a Basic Memory "decisions/<note>" id. None means pending review:
    the check is listed in repo_risk.checks.PENDING_REVIEW for the user's check review.
    """

    def __init__(  # noqa: PLR0913 - the sketch's Tool arguments plus the decision
        self,
        name: str,
        description: str,
        long_running: bool = False,
        requires_sandbox: bool = False,
        license: License | None = None,
        *,
        decision: str | None,
    ) -> None:
        if decision is not None and not decision.strip():
            raise ValueError(f"{name}: decision must name a registered decision, or be None (pending review)")
        super().__init__(name, description, long_running, requires_sandbox, license)
        self.decision = decision

    @property
    def pending_review(self) -> bool:
        """True when no registered decision allows this check yet."""
        return self.decision is None


class ExternalTool(Tool):
    """A pinned open-source program. A missing or failing program makes the check unassessable, never clean.

    Subclasses supply command() and parse(), and may override the hooks initial_payload, skip_reason,
    locate, prepare, environment, timeout and finalize.
    """

    def __init__(  # noqa: PLR0913 - the sketch's Tool arguments plus the source
        self,
        name: str,
        description: str,
        long_running: bool = False,
        requires_sandbox: bool = False,
        license: License | None = None,
        *,
        source: ToolSource,
    ) -> None:
        super().__init__(name, description, long_running, requires_sandbox, license)
        self.source = source

    @property
    def program(self) -> str:
        """The program's name, recorded as Results.tool."""
        return self.source.name

    @property
    def pinned_version(self) -> str | None:
        """The version pinned in uv.lock or config/host-tools.json."""
        return self.source.pinned_version()

    @final
    def run(self, context: RunContext) -> Results:
        """Locate, run and parse the program; every outcome the base class handles is finished here."""
        results = Results(check=self.name, tool=self.program)
        results.payload = self.initial_payload(context)
        self._run_program(context, results)
        self.finalize(context, results)
        return results

    def _run_program(self, context: RunContext, results: Results) -> None:
        if reason := self.skip_reason(context, results.payload):
            results.payload["reason"] = reason
            results.finish(Status.SKIPPED)
            return
        try:
            executable = self.locate(context)
        except ToolUnavailableError as error:
            results.payload["reason"] = str(error)
            results.errors.append(str(error))
            results.finish(Status.NOT_INSTALLED)
            return
        results.tool_version = self.report_version(executable)
        try:
            self.prepare(context, executable, results)
            completed = self.execute(context, executable)
        except subprocess.TimeoutExpired:
            results.errors.append(f"{self.program} timed out after {self.timeout(context)} s")
            results.finish(Status.TIMEOUT)
            return
        except OSError as error:
            results.payload["error"] = str(error)
            results.errors.append(str(error))
            results.finish(Status.ERROR)
            return
        self.parse(context, completed, results)

    # ------------------------------------------------------------------ hooks

    def initial_payload(self, context: RunContext) -> dict[str, Any]:
        """The payload keys every outcome carries."""
        return {}

    def skip_reason(self, context: RunContext, payload: dict[str, Any]) -> str | None:
        """Why the program need not run (e.g. nothing to scan), or None."""
        return None

    def locate(self, context: RunContext) -> Path:
        """The executable; raises ToolUnavailableError when there is none."""
        return self.source.locate()

    def prepare(self, context: RunContext, executable: Path, results: Results) -> None:
        """Just before execute(), with the same handling: an OSError raised here makes the check ERROR."""

    def environment(self, context: RunContext) -> dict[str, str]:
        """The program's environment: no credentials by default."""
        return credential_free_environment()

    def timeout(self, context: RunContext) -> int:
        """Seconds the program may run."""
        return int(context.config.get("deep", {}).get("tool_timeout_seconds", DEFAULT_TOOL_TIMEOUT))

    def finalize(self, context: RunContext, results: Results) -> None:
        """Last changes to the results, after the status is final; called on every path."""

    # ------------------------------------------------------------------ helpers

    def report_version(self, executable: Path) -> str | None:
        """What `<program> --version` prints, or None."""
        try:
            completed = subprocess.run(
                [str(executable), "--version"], capture_output=True, timeout=VERSION_TIMEOUT, check=False
            )
        except (OSError, subprocess.SubprocessError):
            return None
        return completed.stdout.decode("utf-8", "replace").strip()[:80] or None

    def execute(self, context: RunContext, executable: Path) -> subprocess.CompletedProcess[bytes]:
        """Run the program (no shell) in the run's tmp directory."""
        return subprocess.run(
            self.command(context, executable),
            capture_output=True,
            timeout=self.timeout(context),
            cwd=context.run.tmp_dir,
            env=self.environment(context),
            check=False,
        )

    def save_raw(  # noqa: PLR0913 - a keyword-only size limit
        self, context: RunContext, results: Results, text: str, file_name: str, *, limit: int | None = None
    ) -> str:
        """Write raw output to data/scanner_raw/<file_name>; record and return its run-relative POSIX path.

        limit is the number of characters kept, RAW_OUTPUT_LIMIT by default.
        """
        raw_path = context.run.data_dir / "scanner_raw" / file_name
        raw_path.parent.mkdir(parents=True, exist_ok=True)
        raw_path.write_text(text[: RAW_OUTPUT_LIMIT if limit is None else limit], encoding="utf-8")
        relative = raw_path.relative_to(context.run.root).as_posix()
        results.artifacts.append(relative)
        return relative

    @abstractmethod
    def command(self, context: RunContext, executable: Path) -> list[str]:
        """The program's argument list."""

    @abstractmethod
    def parse(self, context: RunContext, completed: subprocess.CompletedProcess[bytes], results: Results) -> None:
        """Turn the program's output into results; must call results.finish()."""


class ToolGroup(Tool):
    """One check built from several external tools.

    It has no detection logic of its own: its run() decides which members run and merges their results.
    """

    def __init__(  # noqa: PLR0913 - the Tool arguments plus the members
        self,
        name: str,
        description: str,
        *,
        members: Sequence[ExternalTool],
        long_running: bool = False,
        requires_sandbox: bool = False,
    ) -> None:
        super().__init__(name, description, long_running, requires_sandbox, None)
        self._members = tuple(members)
        if not self._members:
            raise ValueError(f"{name}: a tool group needs at least one member")
        if mixed := [member.name for member in self._members if member.mode != self.mode]:
            raise ValueError(f"{name}: members not in {self.mode} mode: {', '.join(mixed)}")

    @property
    def members(self) -> tuple[ExternalTool, ...]:
        """The external tools the check is built from."""
        return self._members

    @property
    def program(self) -> str:
        """The member programs joined with "+", recorded as Results.tool."""
        return "+".join(dict.fromkeys(member.program for member in self.members))
