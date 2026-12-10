"""Keep the Docker 23 rootless override aligned with the shared recipe."""

import unittest
from pathlib import Path

import yaml

DOCKER = Path(__file__).resolve().parents[1] / "images/docker"
SHARED_RECIPE = "images/docker/upstream/rootless.Containerfile"
LOCAL_RECIPE = "images/docker/docker-23-rootless/Containerfile"
STATIC_SUBIDS = (
    b"\n# RootlessKit 1.1.0 duplicates subordinate ranges returned by getsubids.\n"
    b"ENV DOCKERD_ROOTLESS_ROOTLESSKIT_FLAGS=--subid-source=static\n"
)


class Docker23RootlessTests(unittest.TestCase):
    def test_image_recipe_extends_shared_recipe_with_static_subids(self) -> None:
        image_dir = DOCKER / "docker-23-rootless"
        shared_recipe = (DOCKER / "upstream/rootless.Containerfile").read_bytes()
        self.assertEqual((image_dir / "Containerfile").read_bytes(), shared_recipe + STATIC_SUBIDS)

        metadata = yaml.safe_load((image_dir / "container.yaml").read_text(encoding="utf-8"))
        self.assertEqual(metadata["build"]["containerfile"], LOCAL_RECIPE)
        self.assertIn(SHARED_RECIPE, metadata["inputs"])
