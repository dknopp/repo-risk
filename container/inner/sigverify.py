"""Runs inside the tools container (network none). Verifies commit signatures locally.

Inputs (read-only mounts):
  /home/scanner/full.git  bare full clone of the project (container volume)
  /in/job.json {"commits": [{"sha", "author_login", "github_verified"}], "keys": {login: {"gpg": [armored], "ssh": [keys]}}}
Output: JSON on stdout.
Each signature is checked against the GitHub-published keys of every author in the window,
then the key that verified it is mapped back to its owner, so a commit signed by a key that
belongs to someone other than its author is visible.
"""
import json
import os
import re
import subprocess

GIT = ["git", "-c", "safe.directory=*", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false",
       "--git-dir=/home/scanner/full.git"]
ENV = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/tmp", "GNUPGHOME": "/tmp/gnupg",
       "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "LC_ALL": "C"}


def sh(cmd, inp=None, timeout=60):
    r = subprocess.run(cmd, input=inp, capture_output=True, timeout=timeout, env=ENV)
    return r.returncode, r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace")


def main():
    job = json.load(open("/in/job.json", encoding="utf-8"))
    os.makedirs("/tmp/gnupg", mode=0o700, exist_ok=True)
    fpr_owner, ssh_owner = {}, {}
    signers = []
    for login, k in (job.get("keys") or {}).items():
        for armored in k.get("gpg") or []:
            sh(["gpg", "--batch", "--import"], armored.encode())
            _, out, _ = sh(["gpg", "--batch", "--with-colons", "--import-options", "show-only", "--import"], armored.encode())
            for m in re.finditer(r"^fpr:+([0-9A-F]{16,40}):", out, re.M):
                fpr_owner[m.group(1)] = login
        for key in k.get("ssh") or []:
            parts = key.split()
            if len(parts) >= 2:
                signers.append(f'* namespaces="git" {parts[0]} {parts[1]}')
                _, out, _ = sh(["ssh-keygen", "-lf", "-"], f"{parts[0]} {parts[1]}".encode())
                m = re.search(r"(SHA256:\S+)", out)
                if m:
                    ssh_owner[m.group(1)] = login
    with open("/tmp/allowed_signers", "w") as f:
        f.write("\n".join(signers) + "\n")
    base = GIT + ["-c", "gpg.ssh.allowedSignersFile=/tmp/allowed_signers"]
    results = []
    for c in job.get("commits") or []:
        sha = c["sha"]
        if not re.fullmatch(r"[0-9a-f]{40}", sha):
            continue
        rc, raw, _ = sh(base + ["cat-file", "commit", sha])
        if rc != 0:
            results.append({"sha": sha, "status": "missing"})
            continue
        head = raw.split("\n\n", 1)[0]
        if "\ngpgsig " not in head and not head.startswith("gpgsig "):
            results.append({"sha": sha, "status": "unsigned", "github_verified": c.get("github_verified")})
            continue
        sigtype = "ssh" if "BEGIN SSH SIGNATURE" in head else "x509" if "BEGIN SIGNED MESSAGE" in head else "gpg"
        rc, out, err = sh(base + ["verify-commit", "--raw", sha])
        text = out + err
        rec = {"sha": sha, "type": sigtype, "author_login": c.get("author_login"), "github_verified": c.get("github_verified")}
        if sigtype == "gpg":
            m = re.search(r"VALIDSIG ([0-9A-F]{40})", text)
            # EXPKEYSIG: valid signature by a key that has since expired (e.g. GitHub's old web-flow key)
            good = ("GOODSIG" in text or "EXPKEYSIG" in text) and m
            if "REVKEYSIG" in text:
                rec["revoked_key"] = True
            if "EXPKEYSIG" in text:
                rec["key_expired_since"] = True
            fp = m.group(1) if m else None
            owner = fpr_owner.get(fp) if fp else None
            if fp and not owner:
                owner = next((o for f, o in fpr_owner.items() if fp.endswith(f) or f.endswith(fp[-16:])), None)
            rec.update(local_verified=bool(good), key=fp, key_owner=owner,
                       detail="no public key among the window's authors" if "NO_PUBKEY" in text else None)
        elif sigtype == "ssh":
            m = re.search(r"(SHA256:\S+)", text)
            good = rc == 0 and "Good" in text
            rec.update(local_verified=bool(good), key=m.group(1) if m else None,
                       key_owner=ssh_owner.get(m.group(1)) if m else None)
        else:
            rec.update(local_verified=None, detail="x509/S-MIME signatures are not verified locally")
        if rec.get("local_verified") and rec.get("key_owner") and c.get("author_login") \
                and rec["key_owner"] not in (c["author_login"], "web-flow"):
            rec["signed_by_other_account"] = True
        rec["status"] = "signed"
        results.append(rec)
    print(json.dumps({"results": results, "gpg_keys_loaded": len(fpr_owner), "ssh_keys_loaded": len(ssh_owner)}))


if __name__ == "__main__":
    main()
