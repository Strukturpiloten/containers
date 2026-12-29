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
EVENT_BASE_FIELDS = {"pull_request": "github.event.pull_request.base.", "merge_group": "github.event.merge_group.base_"}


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

    def workflow_select(
        self, event: str, sha: str, *, context: dict[str, str] | None = None, **overrides: str
    ) -> subprocess.CompletedProcess[str]:
        self.output.unlink(missing_ok=True)
        fields = {
            "github.repository_id": "1275248129",
            "github.event.repository.id": "1275248129",
            "github.event.repository.default_branch": "main",
            "github.event.action": "checks_requested" if event == "merge_group" else "opened",
            "github.event.pull_request.base.repo.id": "1275248129" if event == "pull_request" else "",
            "github.event.merge_group.head_sha": sha if event == "merge_group" else "",
        }
        if event in EVENT_BASE_FIELDS:
            prefix = EVENT_BASE_FIELDS[event]
            fields.update({f"{prefix}sha": self.base, f"{prefix}ref": EVENT_REFS[event]})
        fields.update(context or {})
        # Resolve the selector's actual YAML contexts. Support the old coalescing for regression replay.
        mapped = {}
        for key, expression in self.selector["env"].items():
            names = expression.removeprefix("${{ ").removesuffix(" }}").split(" || ")
            mapped[key] = next((fields[name] for name in names if fields.get(name)), "")
        return subprocess.run(  # noqa: S603 - Executes the checked-in workflow step against the fixture.
            ["bash", "-c", self.selector["run"]],  # noqa: S607
            cwd=self.root,
            env={
                **os.environ,
                **mapped,
                "GITHUB_EVENT_NAME": event,
                "GITHUB_SHA": sha,
                "GITHUB_RUN_ID": "123456",
                "GITHUB_RUN_ATTEMPT": "1",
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
            ("pull_request", {"PR_BASE_REF": "development"}),
            ("merge_group", {"MERGE_GROUP_BASE_REF": ""}),
            ("pull_request", {"DEFAULT_BRANCH": ""}),
            ("pull_request", {"PR_BASE_SHA": "1" * 40}),
            ("merge_group", {"GITHUB_SHA": self.base}),
            ("push", {"PR_BASE_REF": "main"}),
            ("workflow_dispatch", {"PR_BASE_REF": "main"}),
        ):
            with self.subTest(event=event, overrides=overrides):
                result = self.workflow_select(event, sha, **overrides)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.output.read_text(), "profile=full\n")

    def test_cosign_caller_uses_only_own_event_base_sha_and_ref(self) -> None:
        path = ".github/actions/publish-image/action.yml"
        original = b"""runs:
  using: composite
  steps:
    - name: Install Cosign
      uses: sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab # v4.1.4
      with:
        cosign-release: v3.1.4
"""
        self.write(path, original)
        self.base = self.commit()
        self.write(path, original.replace(b"v3.1.4", b"v3.1.7"))
        topic = self.commit()
        preview = self.git("commit-tree", f"{topic}^{{tree}}", "-p", self.base, "-p", topic, "-m", "PR preview")
        for event, tested in (("pull_request", preview), ("merge_group", topic)):
            self.git("checkout", "--quiet", "--detach", tested)
            own, other = (EVENT_BASE_FIELDS[event], next(v for k, v in EVENT_BASE_FIELDS.items() if k != event))
            pr = {"github.event.pull_request.head.sha": topic} if event == "pull_request" else {}
            scenarios = (
                ("valid", {}, "cosign-release"),
                ("crossed-sha", {own + "sha": "", other + "sha": self.base}, "full"),
                ("crossed-ref", {own + "ref": "", other + "ref": EVENT_REFS[event]}, "full"),
                ("missing", {own + "sha": "", own + "ref": ""}, "full"),
                ("foreign-sha", {other + "sha": self.base}, "full"),
                ("foreign-ref", {other + "ref": EVENT_REFS[event]}, "full"),
                ("contradictory", {other + "sha": topic}, "full"),
                ("stale", {own + "sha": topic}, "full"),
            )
            for label, fields, profile in scenarios:
                with self.subTest(event=event, label=label):
                    result = self.workflow_select(event, tested, context=pr | fields)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    lines = self.output.read_text().splitlines()
                    self.assertEqual(lines[-1], f"profile={profile}")
                    if profile == "full":
                        self.assertEqual(lines, ["profile=full"])
                    else:
                        self.assertTrue(
                            lines[0].startswith(f"consumer-binding=1275248129:{event}:{self.base}:{tested}:")
                        )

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
                result = self.workflow_select("merge_group", candidate, MERGE_GROUP_BASE_SHA=base)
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
            "COSIGN_RESULT": "skipped",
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
            env={**os.environ, "COSIGN_BINDING": "", "EXPECTED_BINDING": "", **env},
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode == 0, succeeds, f"{env}: {result.stdout}{result.stderr}")
