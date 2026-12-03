"""Verify that the introductory transition cannot narrow a mixed or later build."""

import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import docker_conformance_scope
from scripts.container_engine import PlanOptions, _selected_images

ROOT = Path(__file__).resolve().parents[1]


class FixtureTransitionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.images = [{"name": name, "inputs": []} for name in sorted(docker_conformance_scope.IMAGES | {"unrelated"})]
        self.old = {path: entries[0] for path, entries in docker_conformance_scope._SHARED_TRANSITION.items()}
        self.new = {path: entries[1] for path, entries in docker_conformance_scope._SHARED_TRANSITION.items()}
        self.new.update(
            dict.fromkeys((*docker_conformance_scope._IMAGE_METADATA, docker_conformance_scope._THIS_FILE), "new")
        )
        self.files = list(self.new)

    def select(self, event: str = "push", *, ref: str = "main", error: bool = False) -> set[str]:
        options = PlanOptions(event, ref, "main", "before", "after", None)
        git_results = OSError("history unavailable") if error else [self.old, self.new]
        with (
            patch("scripts.container_engine._changed_files", return_value=self.files),
            patch("scripts.docker_conformance_scope._entries", side_effect=git_results),
        ):
            return _selected_images(self.images, options)[0]

    def test_exact_introduction_scopes_only_default_branch_publication(self) -> None:
        self.assertEqual(self.select(), docker_conformance_scope.IMAGES)
        self.assertIn("unrelated", self.select(ref="other"))
        for event in ("pull_request", "merge_group"):
            with self.subTest(event=event):
                self.assertIn("unrelated", self.select(event))

    def test_additional_metadata_inside_fixture_directories_keeps_global_builds(self) -> None:
        self.files.append("images/docker/conformance/third/container.yaml")
        self.assertIn("unrelated", self.select())

    def test_mixed_or_unknown_changes_keep_global_builds(self) -> None:
        self.files.append("scripts/runtime_tests.py")
        self.assertIn("unrelated", self.select())
        self.files.pop()
        self.assertIn("unrelated", self.select(error=True))
        with patch("scripts.container_engine._changed_files", return_value=None):
            options = PlanOptions("push", "main", "main", None, "after", None)
            self.assertIn("unrelated", _selected_images(self.images, options)[0])

    def test_changes_to_shared_transition_files_keep_global_builds(self) -> None:
        for path in self.old:
            with self.subTest(path=path):
                original = self.new[path]
                self.new[path] = "modified"
                self.assertIn("unrelated", self.select())
                self.new[path] = original

    def test_transition_cannot_run_again(self) -> None:
        self.old[docker_conformance_scope._IMAGE_METADATA[0]] = "already installed"
        self.assertIn("unrelated", self.select())

    def test_before_tree_entries_match_the_reviewed_producer_base(self) -> None:
        base = "2cbd2e06dfce94b6bc6364bc7c9cd2c65a0cefd9"
        available = subprocess.run(  # noqa: S603 - fixed Git query.
            ["git", "cat-file", "-e", f"{base}^{{tree}}"],  # noqa: S607
            cwd=ROOT,
            capture_output=True,
            check=False,
        )
        if available.returncode:
            self.skipTest("original producer tree not available")
        self.assertEqual(docker_conformance_scope._entries(ROOT, base, *self.old), self.old)
