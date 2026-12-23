"""The inventory check: regex leads, binaries, hidden Unicode and the files that steer builds and agents."""

from __future__ import annotations

from repo_risk.core import Status, log
from repo_risk.source.inventory.constants import NO_SOURCE_TREE
from repo_risk.source.inventory.scan import scan_tree
from repo_risk.tools import SELF_DEFINED_TOOL, CollectorSpec, CollectStage, Results, RunContext, SelfDefinedTool


class InventoryTool(SelfDefinedTool):
    """repo-risk's own inventory of the extracted source tree.

    Pending review: docs/checks-review.md Decisions proposes replacing the regex families and magic-byte
    detection with YARA-X (rule coverage to verify first); no decision note registers this hand-written check.
    """

    collector = CollectorSpec(CollectStage.SOURCE)

    def __init__(self) -> None:
        super().__init__(
            "inventory",
            "Regex leads, binaries, hidden Unicode, agent-instruction and build files in the source tree",
            decision=None,
        )

    def run(self, context: RunContext) -> Results:
        """Scan the source tree; FAILED when there is none."""
        results = Results(check=self.name, tool=SELF_DEFINED_TOOL)
        if not context.run.src.is_dir():
            results.payload = {"ok": False, "error": NO_SOURCE_TREE}
            results.errors = [NO_SOURCE_TREE]
            return results.finish(Status.FAILED)
        tree = scan_tree(context.run.src)
        results.payload = tree.document()
        log(tree.summary())
        return results.finish(Status.OK)
