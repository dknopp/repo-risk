"""The deep-mode container sandbox (Podman or Docker): hardened runs, pinned images and the egress proxy."""

from __future__ import annotations

from repo_risk.deep.sandbox.egress import read_egress_log
from repo_risk.deep.sandbox.engine import SandboxError, detect_engine
from repo_risk.deep.sandbox.images import CONTAINER_DIR, IMAGES, build_inputs_digest, load_images
from repo_risk.deep.sandbox.runner import Sandbox

__all__ = [
    "CONTAINER_DIR",
    "IMAGES",
    "Sandbox",
    "SandboxError",
    "build_inputs_digest",
    "detect_engine",
    "load_images",
    "read_egress_log",
]
