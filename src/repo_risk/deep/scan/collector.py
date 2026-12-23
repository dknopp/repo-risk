"""DeepScanTool: runs the registered deep_scan steps in order and writes data/deep_scan.json."""

from __future__ import annotations

from collections.abc import Mapping

from repo_risk.core import Status, log
from repo_risk.deep.sandbox import Sandbox, detect_engine
from repo_risk.deep.scan.constants import NOTES
from repo_risk.deep.scan.context import Deep, DeepContext
from repo_risk.tools import SELF_DEFINED_TOOL, CollectorSpec, CollectStage, Results, RunContext, SelfDefinedTool, Tool


class DeepScanTool(SelfDefinedTool):
    """Deep mode's analyze tier: every step in `steps` (repo_risk.checks.DEEP_STEPS), in order, in one sandbox.

    Each step's payload becomes keys under `tools`; its errors are added to the check's errors.
    """

    collector = CollectorSpec(CollectStage.SCAN, timeout=14400, replaces=("scanners",))

    def __init__(self, steps: Mapping[str, Tool]) -> None:
        super().__init__(
            "deep_scan",
            "Deep mode analyze tier: free scanners in hardened containers",
            long_running=True,
            requires_sandbox=True,
            decision=None,
        )
        self.steps = steps

    def run(self, context: RunContext) -> Results:
        """Run every step, then record the engine, the images and every sandbox run."""
        run, config = context.run, dict(context.config)
        results = Results(check=self.name, tool=SELF_DEFINED_TOOL)
        engine = detect_engine(config)
        if not engine.get("ok"):
            results.payload["engine"] = engine
            log(f"deep_scan: no container engine ({engine.get('error')})")
            return results.finish(Status.ENGINE_UNAVAILABLE)
        sandbox = Sandbox(run, config, engine)
        deep = Deep(run, config, sandbox)
        step_context = DeepContext(run, config, deep=deep)
        tools: dict = {}
        try:
            for step in self.steps.values():
                step_results = step.run(step_context)
                tools.update(step_results.payload)
                results.errors.extend(step_results.errors)
        finally:
            sandbox.cleanup(volumes=True)
        images = {key: image["ref"] for key, image in sandbox.image_report().items()}
        results.payload = {
            "engine": {key: engine.get(key) for key in ("engine", "version", "arch")},
            "images": images,
            "tools": tools,
            "sandbox_runs": sandbox.log,
            "notes": NOTES,
        }
        results.artifacts = sorted({record["output"] for record in sandbox.log if record.get("output")})
        log(f"deep_scan: {len(tools)} tools, {len(results.errors)} errors")
        return results.finish(Status.OK)
