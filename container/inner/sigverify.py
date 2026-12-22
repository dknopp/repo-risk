"""Runs inside the tools container (network none). Verifies commit signatures locally.

Inputs (read-only mounts):
  /home/scanner/full.git  bare full clone of the project (container volume)
  /in/job.json {"commits": [{"sha", "author_login", "github_verified"}],
                "keys": {login: {"gpg": [armored], "ssh": [keys]}}}
Output: JSON on stdout.
Each signature is checked against the GitHub-published keys of every author in the window,
then the key that verified it is mapped back to its owner, so a commit signed by a key that
belongs to someone other than its author is visible.
"""

import json
import os
import re
import subprocess
from pathlib import Path

GIT = [
    "git",
    "-c",
    "safe.directory=*",
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "core.fsmonitor=false",
    "--git-dir=/home/scanner/full.git",
]
ENV = {
    "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
    "HOME": "/tmp",
    "GNUPGHOME": "/tmp/gnupg",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "LC_ALL": "C",
}
GPG_IMPORT = ["gpg", "--batch", "--import"]
GPG_SHOW = ["gpg", "--batch", "--with-colons", "--import-options", "show-only", "--import"]
ALLOWED_SIGNERS = Path("/tmp/allowed_signers")
SSH_KEY_FIELDS = 2


def run_command(command: list[str], stdin: bytes | None = None, timeout: float = 60) -> tuple[int, str, str]:
    """Run a command in the minimal environment; return (exit code, stdout, stderr)."""
    completed = subprocess.run(command, input=stdin, capture_output=True, timeout=timeout, env=ENV, check=False)
    return (
        completed.returncode,
        completed.stdout.decode("utf-8", "replace"),
        completed.stderr.decode("utf-8", "replace"),
    )


def load_keys(keys: dict) -> tuple[dict, dict]:
    """Import every author's GPG keys and write the SSH allowed-signers file.

    Returns the key owners by GPG fingerprint and by SSH key fingerprint."""
    gpg_owner, ssh_owner = {}, {}
    signers = []
    for login, published in keys.items():
        for armored in published.get("gpg") or []:
            run_command(GPG_IMPORT, armored.encode())
            _, out, _ = run_command(GPG_SHOW, armored.encode())
            for match in re.finditer(r"^fpr:+([0-9A-F]{16,40}):", out, re.M):
                gpg_owner[match.group(1)] = login
        for key in published.get("ssh") or []:
            parts = key.split()
            if len(parts) < SSH_KEY_FIELDS:
                continue
            signers.append(f'* namespaces="git" {parts[0]} {parts[1]}')
            _, out, _ = run_command(["ssh-keygen", "-lf", "-"], f"{parts[0]} {parts[1]}".encode())
            match = re.search(r"(SHA256:\S+)", out)
            if match:
                ssh_owner[match.group(1)] = login
    ALLOWED_SIGNERS.write_text("\n".join(signers) + "\n")
    return gpg_owner, ssh_owner


def _gpg_result(text: str, gpg_owner: dict) -> dict:
    match = re.search(r"VALIDSIG ([0-9A-F]{40})", text)
    # EXPKEYSIG: valid signature by a key that has since expired (e.g. GitHub's old web-flow key)
    good = ("GOODSIG" in text or "EXPKEYSIG" in text) and match
    verdict = {}
    if "REVKEYSIG" in text:
        verdict["revoked_key"] = True
    if "EXPKEYSIG" in text:
        verdict["key_expired_since"] = True
    fingerprint = match.group(1) if match else None
    owner = gpg_owner.get(fingerprint) if fingerprint else None
    if fingerprint and not owner:
        owner = next(
            (
                login
                for known, login in gpg_owner.items()
                if fingerprint.endswith(known) or known.endswith(fingerprint[-16:])
            ),
            None,
        )
    verdict.update(
        local_verified=bool(good),
        key=fingerprint,
        key_owner=owner,
        detail="no public key among the window's authors" if "NO_PUBKEY" in text else None,
    )
    return verdict


def verify(commit: dict, base: list, gpg_owner: dict, ssh_owner: dict) -> dict | None:
    """The local verification result for one commit (None for a malformed sha)."""
    sha = commit["sha"]
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        return None
    code, raw, _ = run_command([*base, "cat-file", "commit", sha])
    if code != 0:
        return {"sha": sha, "status": "missing"}
    head = raw.split("\n\n", 1)[0]
    if "\ngpgsig " not in head and not head.startswith("gpgsig "):
        return {"sha": sha, "status": "unsigned", "github_verified": commit.get("github_verified")}
    if "BEGIN SSH SIGNATURE" in head:
        signature_type = "ssh"
    elif "BEGIN SIGNED MESSAGE" in head:
        signature_type = "x509"
    else:
        signature_type = "gpg"
    code, out, err = run_command([*base, "verify-commit", "--raw", sha])
    text = out + err
    outcome = {
        "sha": sha,
        "type": signature_type,
        "author_login": commit.get("author_login"),
        "github_verified": commit.get("github_verified"),
    }
    if signature_type == "gpg":
        outcome.update(_gpg_result(text, gpg_owner))
    elif signature_type == "ssh":
        match = re.search(r"(SHA256:\S+)", text)
        outcome.update(
            local_verified=bool(code == 0 and "Good" in text),
            key=match.group(1) if match else None,
            key_owner=ssh_owner.get(match.group(1)) if match else None,
        )
    else:
        outcome.update(local_verified=None, detail="x509/S-MIME signatures are not verified locally")
    if (
        outcome.get("local_verified")
        and outcome.get("key_owner")
        and commit.get("author_login")
        and outcome["key_owner"] not in (commit["author_login"], "web-flow")
    ):
        outcome["signed_by_other_account"] = True
    outcome["status"] = "signed"
    return outcome


def main() -> None:
    """Verify the job's commits and print the results as JSON."""
    job = json.loads(Path("/in/job.json").read_text(encoding="utf-8"))
    Path("/tmp/gnupg").mkdir(mode=0o700, exist_ok=True)
    gpg_owner, ssh_owner = load_keys(job.get("keys") or {})
    base = [*GIT, "-c", f"gpg.ssh.allowedSignersFile={ALLOWED_SIGNERS}"]
    results = [
        outcome
        for commit in job.get("commits") or []
        if (outcome := verify(commit, base, gpg_owner, ssh_owner)) is not None
    ]
    print(json.dumps({"results": results, "gpg_keys_loaded": len(gpg_owner), "ssh_keys_loaded": len(ssh_owner)}))


if __name__ == "__main__":
    main()
