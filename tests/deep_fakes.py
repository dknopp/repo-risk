"""Fakes that run deep mode without a container engine or the network.

The fake sandbox answers every container run with canned output chosen by the run's name, and writes the files
a tool would write into its mounted output folder. The helpers take the classes and module paths to patch as
arguments, so the same fakes drive any version of the deep-mode code.
"""

from __future__ import annotations

import contextlib
import copy
import hashlib
import json
import re
import subprocess
from collections.abc import Iterator
from contextlib import ExitStack
from pathlib import Path
from typing import Any
from unittest import mock

from repo_risk.core import PLUGIN_ROOT, Run, Status, write_json

FAKE_ENGINE = {"ok": True, "engine": "podman", "path": "podman", "version": "test", "arch": "amd64"}
NO_ENGINE = {"ok": False, "engine": None, "error": "podman: not found; docker: not found"}
FAKE_OSV = {"status": "skipped", "reason": "no lockfiles"}
# Keys the Results envelope adds; the pre-envelope output had none of them (errors is dropped when empty)
ENVELOPE_KEYS = ("check", "tool", "tool_version", "started", "finished", "artifacts", "normalized_findings")
BUILD_DIGEST = re.compile(r"-[0-9a-f]{12}$")
OUTCOMES = ("ok", "failed", "timeout")

GO_LIST = (
    '{\n\t"Path": "example.com/app",\n\t"Main": true\n}\n'
    '{\n\t"Path": "golang.org/x/text",\n\t"Version": "v0.3.0"\n}\n'
    '{\n\t"Path": "github.com/a/b",\n\t"Version": "v1.2.3",\n\t"Indirect": true\n}\n'
)
LEAKS = [{"RuleID": "generic-api-key", "File": "app.py", "StartLine": 1, "Secret": "REDACTED", "Entropy": 4.1}]
SIGVERIFY = {
    "results": [
        {"sha": "a" * 40, "status": "signed", "github_verified": "true", "local_verified": True},
        {"sha": "b" * 40, "status": "unsigned", "github_verified": "false"},
    ],
    "gpg_keys_loaded": 1,
    "ssh_keys_loaded": 0,
}
GRYPE = {
    "matches": [
        {
            "vulnerability": {"id": "GHSA-1", "severity": "High", "fix": {"versions": ["2.0"], "state": "fixed"}},
            "artifact": {"name": "left-pad", "version": "1.0.0", "type": "npm", "locations": [{"path": "/x"}]},
        }
    ]
}
GOVULNCHECK = (
    json.dumps({"osv": {"id": "GO-1", "summary": "bad"}})
    + "\n"
    + json.dumps({"finding": {"osv": "GO-1", "trace": [{"package": "p", "function": "F"}]}})
)
MALCONTENT = {
    "Files": {
        "/src/app.py": {
            "RiskLevel": "HIGH",
            "RiskScore": 3,
            "Behaviors": [{"ID": "net/http/post", "RiskLevel": "HIGH", "RiskScore": 3, "Description": "posts"}],
        }
    }
}
CAPA = {"rules": {"write file": {"meta": {"attack": []}}}, "meta": {"analysis": {"format": "elf"}}}
GUARDDOG = {"issues": 1, "results": {"exec-base64": [{"location": "app.py:1"}]}}
ZIZMOR = [
    {
        "ident": "unpinned-uses",
        "determinations": {"severity": "High", "confidence": "High"},
        "desc": "unpinned action",
        "locations": [
            {
                "symbolic": {"key": {"Local": {"given_path": "/src/.github/workflows/x.yml"}}},
                "concrete": {"location": {"start_point": {"row": 5}}},
            }
        ],
    }
]
POUTINE = {
    "rules": {"pr_runs_on_self_hosted": {"level": "warning", "title": "self-hosted"}},
    "findings": [{"rule_id": "pr_runs_on_self_hosted", "meta": {"path": ".github/workflows/x.yml", "line": 4}}],
}
OPENGREP = {
    "results": [
        {
            "check_id": "python.lang.security.eval",
            "path": "/src/app.py",
            "start": {"line": 1},
            "extra": {"severity": "ERROR", "message": "eval", "metadata": {"cwe": ["CWE-95"]}},
        }
    ],
    "errors": [],
}
SCANCODE = {
    "files": [
        {"type": "file", "path": "src/app.py", "detected_license_expression_spdx": "GPL-3.0-only", "holders": []},
        {"type": "file", "path": "src/LICENSE", "detected_license_expression_spdx": "MIT", "is_legal": True},
    ],
    "summary": {"declared_license_expression": "mit", "license_clarity_score": {"score": 90}},
}
SCC = [{"Name": "Python", "Count": 1, "Code": 10, "Comment": 1, "Complexity": 2}]
SYFT = {"artifacts": [{"name": "left-pad", "version": "1.0.0", "type": "npm"}]}
PACKAGE_LOCK = {
    "name": "app",
    "lockfileVersion": 3,
    "packages": {"": {"name": "app"}, "node_modules/left-pad": {"version": "1.0.0"}},
}

# Canned stdout by sandbox run name, first matching prefix wins
CANNED_STDOUT: tuple[tuple[str, str], ...] = (
    ("full-clone-info", "12345\n42\n"),
    ("full-clone", ""),
    ("betterleaks-", json.dumps(LEAKS)),
    ("sigverify", json.dumps(SIGVERIFY)),
    ("syft-", ""),
    ("grype-db-update", ""),
    ("grype-", json.dumps(GRYPE)),
    ("govulncheck-", GOVULNCHECK),
    ("malcontent-", json.dumps(MALCONTENT)),
    ("capa-", json.dumps(CAPA)),
    ("guarddog-", json.dumps(GUARDDOG)),
    ("zizmor", json.dumps(ZIZMOR)),
    ("poutine", json.dumps(POUTINE)),
    ("opengrep", json.dumps(OPENGREP)),
    ("scancode", ""),
    ("scc", json.dumps(SCC)),
    ("npm-lock-", ""),
    ("go-mod-", GO_LIST),
)


def make_fixture_run(root: Path) -> Run:
    """A run directory with a small source tree and the lite-mode data deep mode reads (written unvalidated)."""
    run = Run.create(root)
    write_json(run.data_path("target.json"), {"owner": "o", "repo": "r"})
    files = {
        ".github/workflows/x.yml": "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n",
        "package.json": json.dumps({"name": "app", "version": "1.0.0", "dependencies": {"left-pad": "^1.0.0"}}),
        "go.mod": "module example.com/app\n\ngo 1.22\n",
        "app.py": "print('hello')\n",
        "bin/tool": "\x7fELF fake",
    }
    for relative, text in files.items():
        path = run.src / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    write_json(
        run.data_path("inventory.json"),
        {"top_extensions": [[".py", 1]], "binary_files": [{"path": "bin/tool", "kind": "ELF executable", "bytes": 10}]},
    )
    write_json(
        run.data_path("history.json"), {"commits": [{"sha": "a" * 40, "author_login": "alice", "verified": True}]}
    )
    return run


def fake_config(root: Path, tools: dict[str, str] | None = None) -> dict:
    """config/default-config.json with the tool caches under root and the given deep.tools switches."""
    config = json.loads((PLUGIN_ROOT / "config" / "default-config.json").read_text(encoding="utf-8"))
    config = {key: value for key, value in config.items() if not key.startswith("_")}
    config["deep"] = copy.deepcopy(config["deep"])
    config["deep"]["cache_dir"] = str(Path(root) / "cache")
    config["deep"]["tools"].update(tools or {})
    return config


def run_id_of(run: Run) -> str:
    """The sandbox's run id for a run (it labels volumes and containers)."""
    return hashlib.sha256(str(run.root).encode()).hexdigest()[:10]


def _canned(name: str) -> str:
    return next((text for prefix, text in CANNED_STDOUT if name.startswith(prefix)), "")


def _mounted(mounts: Any, container_path: str) -> Path | None:
    for host, path, _mode in mounts or ():
        if path == container_path and not str(host).startswith("vol:"):
            return Path(host)
    return None


def _write_tool_files(name: str, mounts: Any) -> None:
    """The files a tool writes into its mounted output folder."""
    out_dir, work_dir = _mounted(mounts, "/out"), _mounted(mounts, "/w")
    if name.startswith("syft-") and out_dir:
        target = name.removeprefix("syft-")
        (out_dir / f"{target}.syft.json").write_text(json.dumps(SYFT), encoding="utf-8")
        (out_dir / f"{target}.cdx.json").write_text("{}", encoding="utf-8")
    elif name == "scancode" and out_dir:
        (out_dir / "scancode.json").write_text(json.dumps(SCANCODE), encoding="utf-8")
    elif name.startswith("npm-lock-") and work_dir:
        (work_dir / "package-lock.json").write_text(json.dumps(PACKAGE_LOCK), encoding="utf-8")


def _record_status(outcome: str) -> dict[str, Any]:
    if outcome == "timeout":
        return {"status": Status.TIMEOUT}
    if outcome == "failed":
        return {"status": Status.FAILED, "exit_code": 1, "stderr_tail": "tool failed"}
    return {"status": Status.OK, "exit_code": 0, "stderr_tail": ""}


def install_fakes(stack: ExitStack, sandbox_cls: type, patches: dict[str, Any], outcome: str = "ok") -> None:
    """Patch sandbox_cls so no engine is used, then apply patches (dotted name -> value).

    outcome "ok" gives canned output; "failed" and "timeout" give empty output and that status for every run.
    """
    if outcome not in OUTCOMES:
        raise ValueError(f"outcome must be one of {OUTCOMES}")

    def fake_cli(self: Any, *args: str, **_options: Any) -> subprocess.CompletedProcess:
        return subprocess.CompletedProcess(list(args), 0, b"", b"")

    @contextlib.contextmanager
    def fake_egress(self: Any, kinds: list[str], label: str, whois: bool = False) -> Iterator[Path]:
        yield self.run.data_dir / "egress" / label / "egress.jsonl"

    def fake_run_tool(self: Any, name: str, key: str, cmd: list[str], **options: Any) -> dict:
        out_path = self.raw / f"{name}.out"
        out_path.write_text(_canned(name) if outcome == "ok" else "", encoding="utf-8")
        if outcome == "ok":
            _write_tool_files(name, options.get("mounts"))
        record = {"tool": name, "image": key, "network": options.get("network", "none"), "command": cmd}
        record.update(_record_status(outcome))
        record["seconds"] = 0.0
        record["output"] = out_path.relative_to(self.run.root).as_posix()
        self.log.append(record)
        return record

    stack.enter_context(mock.patch.object(sandbox_cls, "_cli", fake_cli))
    stack.enter_context(mock.patch.object(sandbox_cls, "egress", fake_egress))
    stack.enter_context(mock.patch.object(sandbox_cls, "run_tool", fake_run_tool))
    for target, value in patches.items():
        stack.enter_context(mock.patch(target, value))


def _replace_strings(node: Any, old: str, new: str) -> Any:
    if isinstance(node, str):
        return node.replace(old, new)
    if isinstance(node, list):
        return [_replace_strings(child, old, new) for child in node]
    if isinstance(node, dict):
        return {key: _replace_strings(child, old, new) for key, child in node.items()}
    return node


def normalise(document: dict, run_id: str) -> dict:
    """The document without the envelope keys, with the run id and image build digests replaced.

    An empty `errors` list is dropped (the envelope always writes one); `status` is kept.
    """
    plain = {key: value for key, value in document.items() if key not in ENVELOPE_KEYS}
    if plain.get("errors") == []:
        del plain["errors"]
    if isinstance(plain.get("images"), dict):
        plain["images"] = {key: BUILD_DIGEST.sub("-DIGEST", str(ref)) for key, ref in plain["images"].items()}
    return _replace_strings(plain, run_id, "RUNID")
