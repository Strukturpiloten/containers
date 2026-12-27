"""Exercise the CI profiles and gate with disposable Git history."""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

from scripts import ci_validation
from scripts import container_engine as engine

ROOT = Path(__file__).resolve().parents[1]
PLANNER = "scripts/ci_validation.py"
IGNORE_RULES = (ROOT / ".gitignore").read_bytes()
EVENT_REFS = {"pull_request": "main", "merge_group": "refs/heads/main"}


class ValidationProfileTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.git("init", "--quiet", "--template=", "--object-format=sha1")
        self.write(PLANNER, (ROOT / PLANNER).read_bytes())
        self.write(".gitignore", IGNORE_RULES)
        self.base = self.commit()
        jobs = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_bytes())["jobs"]
        self.selector = next(step for step in jobs["validate"]["steps"] if step.get("id") == "validation-profile")
        self.output = self.root / ".git/profile-output"

    def git(self, *args: str) -> str:
        return subprocess.run(  # noqa: S603 - Only fixed Git fixture commands and test data.
            [  # noqa: S607
                "git",
                "-c",
                "user.name=CI fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "core.filemode=true",
                *args,
            ],
            cwd=self.root,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()

    def write(self, name: str, content: bytes) -> None:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)

    def commit(self) -> str:
        self.git("add", "--all")
        self.git("commit", "--allow-empty", "--quiet", "-m", "Test input")
        return self.git("rev-parse", "HEAD")

    def set_ignore(self, content: bytes = IGNORE_RULES + b"\n# Reviewed ignore-only edit\n") -> str:
        self.write(".gitignore", content)
        return self.commit()

    def workflow_select(self, event: str, sha: str, **overrides: str) -> subprocess.CompletedProcess[str]:
        self.output.unlink(missing_ok=True)
        return subprocess.run(  # noqa: S603 - Executes the checked-in workflow step against the fixture.
            ["bash", "-c", self.selector["run"]],  # noqa: S607
            cwd=self.root,
            env={
                **os.environ,
                "BASE_REF": EVENT_REFS.get(event, ""),
                "BEFORE": self.base,
                "DEFAULT_BRANCH": "main",
                "GITHUB_EVENT_NAME": event,
                "GITHUB_SHA": sha,
                "GITHUB_OUTPUT": str(self.output),
                "RUNNER_TEMP": str(self.root / ".git"),
                **overrides,
            },
            capture_output=True,
            text=True,
            check=False,
        )

    def assert_profile(self, sha: str, expected: str) -> None:
        for event in EVENT_REFS:
            with self.subTest(event=event):
                self.assertEqual(ci_validation.validation_profile(self.root, event, self.base, sha), expected)

    def test_exact_root_edit_passes_focused_checks_from_protected_base_on_both_events(self) -> None:
        queue_sha = self.set_ignore()
        pr_sha = self.git(
            "commit-tree", f"{queue_sha}^{{tree}}", "-p", self.base, "-p", queue_sha, "-m", "Test PR merge"
        )
        for event, sha in (("pull_request", pr_sha), ("merge_group", queue_sha)):
            with self.subTest(event=event):
                self.git("checkout", "--detach", "--force", sha)
                # The committed postimage and protected planner take precedence over local edits.
                self.write(".gitignore", b"*\n")
                self.write(PLANNER, b"raise RuntimeError('worktree planner must not run')\n")
                result = self.workflow_select(event, sha)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.output.read_text(), "profile=root-ignore\n")
                self.assertIn(f"{sha} against {self.base}", result.stdout)
                self.assertEqual(list((self.root / ".git").glob("ci-validation.*.py")), [])

    def test_untrusted_or_unavailable_event_inputs_keep_full_validation(self) -> None:
        sha = self.set_ignore()
        for event, overrides in (
            ("pull_request", {"BASE_REF": "development"}),
            ("merge_group", {"BASE_REF": ""}),
            ("pull_request", {"DEFAULT_BRANCH": ""}),
            ("pull_request", {"BEFORE": "1" * 40}),
            ("merge_group", {"GITHUB_SHA": self.base}),
            ("push", {"BASE_REF": "main"}),
            ("workflow_dispatch", {"BASE_REF": "main"}),
        ):
            with self.subTest(event=event, overrides=overrides):
                result = self.workflow_select(event, sha, **overrides)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.output.read_text(), "profile=full\n")

    def test_shallow_history_retains_full_validation(self) -> None:
        sha = self.set_ignore()
        self.write(".git/shallow", self.base.encode() + b"\n")
        self.assert_profile(sha, "full")

    def test_wrong_base_or_old_pr_base_retains_full_validation(self) -> None:
        changed_tree = self.set_ignore()
        sha = self.commit()
        self.git("checkout", "--detach", self.base)
        self.write("side.txt", b"non-ancestor\n")
        side_commit = self.commit()
        self.git("checkout", "--detach", sha)
        self.assertEqual(ci_validation.validation_profile(self.root, "merge_group", side_commit, sha), "full")
        self.assertEqual(ci_validation.validation_profile(self.root, "pull_request", self.base, sha), "full")
        self.assertEqual(ci_validation.validation_profile(self.root, "merge_group", self.base, sha), "root-ignore")
        self.assertEqual(ci_validation.validation_profile(self.root, "pull_request", changed_tree, sha), "full")

    def test_empty_nested_mixed_rename_delete_add_type_and_mode_changes_keep_full_validation(self) -> None:
        self.assert_profile(self.commit(), "full")
        self.write("tests/.gitignore", b"probe\n")
        self.assert_profile(self.commit(), "full")
        for path in ("tests/.gitignore", "docs/example.md", "weird\n.gitignore"):
            with self.subTest(path=path):
                self.git("reset", "--hard", self.base)
                self.write(path, b"updated\n")
                self.assert_profile(self.set_ignore(), "full")

        self.git("reset", "--hard", self.base)
        path = self.root / ".gitignore"
        self.git("mv", ".gitignore", "renamed-ignore")
        self.assert_profile(self.commit(), "full")

        self.git("reset", "--hard", self.base)
        path.unlink()
        self.assert_profile(self.commit(), "full")
        self.base = self.git("rev-parse", "HEAD")
        self.assert_profile(self.set_ignore(), "full")

        self.base = self.git("rev-parse", "HEAD")
        path.unlink()
        path.symlink_to(PLANNER)
        self.assert_profile(self.commit(), "full")
        self.git("reset", "--hard", self.base)
        path.chmod(0o755)
        self.assert_profile(self.set_ignore(IGNORE_RULES + b"# Mode and contents changed\n"), "full")

    def test_full_profile_keeps_existing_docs_image_and_generator_impact(self) -> None:
        images = [
            {"name": "fixture", "inputs": ["images/fixture/**"]},
            {"name": "unrelated", "inputs": ["images/unrelated/**"]},
        ]
        for path, expected in (
            ("docs/example.md", set()),
            ("images/fixture/Containerfile", {"fixture"}),
            ("scripts/container_engine.py", {"fixture", "unrelated"}),
        ):
            with self.subTest(path=path):
                self.git("reset", "--hard", self.base)
                self.write(path, b"updated\n")
                sha = self.set_ignore()
                self.assert_profile(sha, "full")
                with patch.object(engine, "_repo_root", return_value=self.root):
                    for event in EVENT_REFS:
                        options = engine.PlanOptions(event, "fixture", "main", self.base, sha, None)
                        self.assertEqual(engine._selected_image_names(images, options), expected)

    def test_ignore_or_whitespace_failure_never_exports_a_focused_result(self) -> None:
        for rules, diagnostic in (
            (IGNORE_RULES.replace(b"/tmp/\n", b"tmp/\n"), "tests/tmp/fixture.txt"),
            (IGNORE_RULES.replace(b"/tmp/\n", b"/tmp\n"), "for: tmp"),
            (IGNORE_RULES + b"!tests/private.env\n", "tests/private.env"),
            (IGNORE_RULES + b"shared/*.env\n", "shared/oci-labels.env"),
            (IGNORE_RULES + b"scripts/\n", "scripts/container_engine.py"),
            (IGNORE_RULES + b"# Trailing space \n", "trailing whitespace"),
        ):
            with self.subTest(diagnostic=diagnostic):
                self.git("reset", "--hard", self.base)
                sha = self.set_ignore(rules)
                for event in EVENT_REFS:
                    with self.subTest(event=event):
                        result = self.workflow_select(event, sha)
                        self.assertNotEqual(result.returncode, 0, result.stdout)
                        self.assertIn(diagnostic, result.stderr)
                        self.assertFalse(self.output.exists())

    def test_first_adoption_and_changed_planner_keep_full_validation(self) -> None:
        (self.root / PLANNER).unlink()
        no_planner = self.commit()
        self.write(PLANNER, b"print('root-ignore')\n")
        candidate = self.set_ignore()
        for base in (self.base, no_planner):
            with self.subTest(base=base):
                result = self.workflow_select("merge_group", candidate, BEFORE=base)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.output.read_text(), "profile=full\n")

    def test_bad_trusted_planner_results_fail_the_step(self) -> None:
        for planner in (b"print('unexpected')\n", b"raise SystemExit(1)\n"):
            with self.subTest(planner=planner):
                self.write(PLANNER, planner)
                self.base = self.commit()
                candidate = self.set_ignore()
                result = self.workflow_select("merge_group", candidate)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertFalse(self.output.exists())


class RequiredCITests(unittest.TestCase):
    def test_selected_job_failures_and_missing_results_block_both_events(self) -> None:
        jobs = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_bytes())["jobs"]
        aggregate = jobs["required-ci"]["steps"][0]["run"]
        self.assertEqual(jobs["plan"]["if"], "needs.validate.outputs.profile == 'full'")
        full = {
            "VALIDATION_PROFILE": "full",
            "VALIDATE_RESULT": "success",
            "PLAN_RESULT": "success",
            "HAS_BUILDS": "true",
            "SMOKE_RESULT": "success",
            "HAS_PAYLOADS": "true",
            "PAYLOAD_RESULT": "success",
        }
        focused = {
            **full,
            "VALIDATION_PROFILE": "root-ignore",
            "PLAN_RESULT": "skipped",
            "HAS_BUILDS": "",
            "SMOKE_RESULT": "skipped",
            "HAS_PAYLOADS": "",
            "PAYLOAD_RESULT": "skipped",
        }
        no_builds = {
            **full,
            "HAS_BUILDS": "false",
            "SMOKE_RESULT": "skipped",
            "HAS_PAYLOADS": "false",
            "PAYLOAD_RESULT": "skipped",
        }
        for event in EVENT_REFS:
            for profile in (full, focused, no_builds):
                with self.subTest(event=event, profile=profile):
                    self.assert_gate(aggregate, {**profile, "GITHUB_EVENT_NAME": event}, succeeds=True)
                    for key, good_value in profile.items():
                        for invalid in {"", "skipped", "failure", "cancelled"} - {good_value}:
                            if profile is focused and key in {"HAS_BUILDS", "HAS_PAYLOADS"}:
                                continue
                            self.assert_gate(
                                aggregate, {**profile, "GITHUB_EVENT_NAME": event, key: invalid}, succeeds=False
                            )

    def assert_gate(self, aggregate: str, env: dict[str, str], *, succeeds: bool) -> None:
        result = subprocess.run(  # noqa: S603 - Runs the checked-in aggregate with synthetic job results.
            ["bash", "-c", aggregate],  # noqa: S607
            env={**os.environ, **env},
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode == 0, succeeds, f"{env}: {result.stdout}{result.stderr}")
