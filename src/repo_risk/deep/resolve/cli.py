"""Deep mode, resolve tier: build complete dependency trees inside the sandbox.

Two jobs, each run in a hardened container whose only network exit is the allowlist
proxy for that ecosystem's registry:

1. Project lockfiles that are missing. Only the manifest files are copied into a staging
   folder (package.json, pyproject.toml / requirements*, go.mod/go.sum, Cargo.toml), so the
   project's own tool configuration (.npmrc, .yarnrc, pip.conf, uv.toml, .cargo/config,
   rust-toolchain) can neither redirect the resolver nor run anything. Resolution never runs
   install scripts or builds:
     npm    npm install --package-lock-only --ignore-scripts
     PyPI   uv pip compile --no-build   (refuses source-only packages instead of building them)
     Go     go mod download + go list -m (GOTOOLCHAIN=local, GOPROXY=proxy.golang.org only, CGO off)
     Cargo  cargo generate-lockfile     (build.rs is never run by lockfile generation)
   Maven/Gradle are not resolved: their resolution executes build logic.

2. Consumer trees: what a user actually gets when installing the project's own published
   package (latest version). npm: install --ignore-scripts --no-bin-links, then
   `npm audit signatures` (registry signatures and provenance attestations, verified
   cryptographically). PyPI: uv pip compile of name==version, wheels downloaded with
   --only-binary, and pypi-attestations verification of the release files. crates.io:
   generate-lockfile + fetch. The downloaded files stay on disk as data for the analyze
   tier (malcontent, GuardDog); nothing in them is executed. The consumer-tree builders
   live in resolve_consumers.py.

Usage: python -I resolve.py <run_dir>
"""

from __future__ import annotations

from repo_risk.checks import Check, run_check
from repo_risk.core import main_guard, run_from_argv


@main_guard
def main() -> None:
    """Resolve the project's and its consumers' dependency trees and write data/resolve.json."""
    run = run_from_argv(__doc__)
    run_check(Check.RESOLVE, run)


if __name__ == "__main__":
    main()
