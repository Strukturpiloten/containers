"""Recognize the single reviewed publication transition for the DockerLens fixtures."""

from __future__ import annotations

import subprocess
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pathlib import Path

IMAGES = frozenset({"docker-29-8-1-conformance-rootless", "docker-debian-11-conformance-rootless"})
_IMAGE_METADATA = tuple(f"images/docker/{image}/container.yaml" for image in sorted(IMAGES))
_THIS_FILE = "scripts/docker_conformance_scope.py"
_FIXTURE_DIRECTORIES = ("images/docker/conformance/", *(f"images/docker/{image}/" for image in sorted(IMAGES)))
_FIXTURE_FILES = frozenset(
    {
        "docs/image-catalogue.json",
        "docs/image-catalogue.md",
        "docs/operations.md",
        "images/docker/README.md",
        "scripts/runtime_docker_conformance.py",
        "tests/test_docker_conformance.py",
        "tests/test_docker_conformance_scope.py",
        "tests/test_docker_curl.py",
        "tests/test_docker_debian11_conformance.py",
        "tests/test_docker_upstream_conformance.py",
    }
)

# Bind shared inputs and their regression tests to the reviewed transition,
# including their modes.
_SHARED_TRANSITION = {
    ".github/renovate.json": (
        "100644 blob bf3a608d2697200e59edde98cd7a5fc0875ee907",
        "100644 blob f9eb3dd66952c4b3ca4355fa07959ec27d6c8f59",
    ),
    "container.schema.json": (
        "100644 blob 3399a3283c5dff6094f12342bcaaa8d1bc5e2c95",
        "100644 blob 57f116a13a2d02f2fbc4059f696980d4901ab38a",
    ),
    "images/docker/platforms/install-packages.sh": (
        "100755 blob 7801db60fccb3d54d8aef11efad29c61942e2011",
        "100755 blob cf6ee1e59707d21d407c67cf8185c968fc421434",
    ),
    "scripts/container_engine.py": (
        "100644 blob 01e8ce7b9d053be124240bea08d63b88585b97d4",
        "100644 blob 765e343e6323417bd34b5ec45bd7f86dd77fe249",
    ),
    "scripts/evidence_gate.py": (
        "100644 blob a4100e7d57e63b410ab497f0164bf3b80ead4ef0",
        "100644 blob d07fcba9d1ce9e651258235c680d98e5e41a3081",
    ),
    "scripts/runtime_docker.py": (
        "100644 blob 7a2d4441730500d34cfb6078911ab630c8aec045",
        "100644 blob 5e166bd3bff57382d1e526a6cda4b2f22f4afd9a",
    ),
    "tests/test_container_engine.py": (
        "100644 blob 826af59dfc672c349918f4756504c6366b829131",
        "100644 blob 11e4330cd12e6cb688cd2869ee5038bec490659f",
    ),
    "tests/test_evidence_gate.py": (
        "100644 blob 82698baccb14e235dfc278bf086b1b9d7c08fe2f",
        "100644 blob adc9fb79f4d803b58b94b28280114073f09e7d44",
    ),
    "tests/test_runtime_tests.py": (
        "100644 blob c391e27b30137a53d362dc112cd04ee615fba200",
        "100644 blob d3999195482f0d3d756960fce6b545fa7f208fd4",
    ),
}


def _entries(root: Path, revision: str, *paths: str) -> dict[str, str]:
    result = subprocess.run(  # noqa: S603 - Git receives separate revision and path arguments.
        ["git", "ls-tree", "--full-tree", revision, "--", *paths],  # noqa: S607
        cwd=root,
        capture_output=True,
        text=True,
        check=True,
    )
    return dict(line.split("\t", 1)[::-1] for line in result.stdout.splitlines())


def matches(root: Path, before: str, after: str, files: list[str]) -> bool:
    """Keep normal selection for mixed, later, modified, or unverifiable changes."""
    introduced = {*_IMAGE_METADATA, _THIS_FILE}
    required = introduced | _SHARED_TRANSITION.keys()
    changed = set(files)
    fixture_paths = changed - required - _FIXTURE_FILES
    if not required <= changed or any(
        not path.startswith(_FIXTURE_DIRECTORIES) or path.endswith("/container.yaml") for path in fixture_paths
    ):
        return False
    try:
        old = _entries(root, before, *sorted(required))
        new = _entries(root, after, *sorted(required))
    except OSError, ValueError, subprocess.SubprocessError:
        return False
    return (
        not introduced & old.keys()
        and introduced <= new.keys()
        and all((old.get(path), new.get(path)) == entries for path, entries in _SHARED_TRANSITION.items())
    )
