"""The pinned deep-mode images (container/images.json), and the build-input digest in a built image's tag."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from repo_risk.core import PLUGIN_ROOT

CONTAINER_DIR = PLUGIN_ROOT / "container"
IMAGES = CONTAINER_DIR / "images.json"


def build_inputs_digest(containerfile: str) -> str:
    """Short sha256 over a Containerfile and every local file its COPY lines bring in, so a
    built image's tag changes whenever its inputs do (an old image is never silently reused)."""
    container_dir = Path(CONTAINER_DIR)
    hasher = hashlib.sha256()
    files = [containerfile]
    for line in (container_dir / containerfile).read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if parts and parts[0].upper() == "COPY" and not any(part.startswith("--from") for part in parts):
            files += [part for part in parts[1:-1] if not part.startswith("--")]
    for name in files:
        hasher.update(name.encode() + b"\0")
        hasher.update((container_dir / name).read_bytes())
    return hasher.hexdigest()[:12]


def load_images() -> dict:
    """Every image in images.json by key; a built image's tag ends with its build-input digest."""
    images = {key: spec for key, spec in json.loads(IMAGES.read_text(encoding="utf-8")).items() if key[0] != "_"}
    for spec in images.values():
        if spec.get("build"):
            spec["tag"] = f"{spec['tag']}-{build_inputs_digest(spec['build'])}"
    return images
