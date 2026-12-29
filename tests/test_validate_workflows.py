"""The workflow gate requires both pinned linters in the caller's directory."""

from __future__ import annotations

import hashlib
import io
import json
import re
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import validate_workflows as workflows
from scripts.workflow_config import CONFIG, CONFIG_PATH

LOCK = workflows.ROOT / workflows.LOCK_PATH
VERSION = CONFIG["ACTIONLINT_VERSION"]


class WorkflowValidationTests(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.pins = workflows.load_pins(LOCK, VERSION, VERSION)

    def _archive_fixtures(self) -> tuple[Path, workflows.Pins]:
        archives = self.root / "archives"
        archives.mkdir()
        pins = self.pins.copy()
        for machine, arch in workflows.LINUX_ARCHITECTURES.items():
            for tool in ("actionlint", "shellcheck"):
                release, _ = pins[tool, arch]
                _, filename, member = workflows._asset(tool, machine, arch, release)
                archive = archives / filename
                test_bytes = f"fixture {arch} {tool} {release}".encode()
                mode = "w:xz" if filename.endswith(".xz") else "w:gz"
                with tarfile.open(archive, mode) as contents:
                    executable = tarfile.TarInfo(member)
                    executable.size = len(test_bytes)
                    contents.addfile(executable, io.BytesIO(test_bytes))
                pins[tool, arch] = release, workflows._sha256(archive)
        return archives, pins

    def test_requires_shellcheck_before_invoking_actionlint(self) -> None:
        actionlint = self.root / "actionlint"
        actionlint.touch(mode=0o755)
        with (
            patch.object(workflows.subprocess, "run") as run,
            self.assertRaisesRegex(ValueError, "Required shellcheck .* is missing"),
        ):
            workflows.check(self.root, "x86_64", self.pins)
        run.assert_not_called()

    def test_uses_explicit_shellcheck_and_propagates_lint_failure(self) -> None:
        archives, pins = self._archive_fixtures()
        installed = self.root / "installed"

        def verify_invocation(args: list[str | Path], **kwargs: object) -> subprocess.CompletedProcess:
            actionlint, color, option, shellcheck = args
            self.assertEqual((color, option), ("-color", "-shellcheck"))
            for binary in (actionlint, shellcheck):
                self.assertIsInstance(binary, Path)
                self.assertNotEqual(binary.parent, installed)
                self.assertEqual(binary.read_bytes(), (installed / binary.name).read_bytes())
            self.assertNotIn("SHELLCHECK_OPTS", kwargs["env"])
            return subprocess.CompletedProcess(args, 1)

        with (
            patch.dict("os.environ", {"SHELLCHECK_OPTS": "-e SC2086"}),
            patch.object(workflows.subprocess, "run", side_effect=verify_invocation) as run,
        ):
            workflows.install(installed, archives, "x86_64", pins)
            self.assertEqual(workflows.check(installed, "x86_64", pins), 1)
        run.assert_called_once()

    def test_check_refuses_same_version_replacements_and_corrupt_retained_archive(self) -> None:
        archives, pins = self._archive_fixtures()
        installed = self.root / "installed"
        with patch.object(workflows.subprocess, "run") as run:
            workflows.install(installed, archives, "x86_64", pins)
            for tool in ("actionlint", "shellcheck"):
                with self.subTest(tool=tool):
                    release, _ = pins[tool, "amd64"]
                    binary = installed / tool
                    original = binary.read_bytes()
                    version_output = release[1:] if tool == "actionlint" else f"version: {release[1:]}"
                    binary.write_text(f"#!/bin/sh\necho '{version_output}'\n")
                    with self.assertRaisesRegex(ValueError, rf"Installed {tool} .* differs from its pinned archive"):
                        workflows.check(installed, "x86_64", pins)
                    binary.write_bytes(original)
            release, _ = pins["shellcheck", "amd64"]
            _, filename, _ = workflows._asset("shellcheck", "x86_64", "amd64", release)
            (installed / filename).write_bytes(b"corrupt")
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                workflows.check(installed, "x86_64", pins)
        run.assert_not_called()

    def test_install_refuses_wrong_or_missing_arm64_archives_with_valid_amd64(self) -> None:
        archives, pins = self._archive_fixtures()
        installed = self.root / "installed"
        for tool in ("actionlint", "shellcheck"):
            with self.subTest(tool=tool):
                release, _ = pins[tool, "arm64"]
                _, filename, _ = workflows._asset(tool, "aarch64", "arm64", release)
                asset = archives / filename
                original = asset.read_bytes()
                asset.write_bytes(b"wrong ARM64 bytes")
                with self.assertRaisesRegex(ValueError, rf"SHA-256 mismatch for {re.escape(filename)}"):
                    workflows.install(installed, archives, "x86_64", pins)
                self.assertEqual(list(installed.iterdir()), [])
                asset.unlink()
                with self.assertRaisesRegex(FileNotFoundError, re.escape(filename)):
                    workflows.install(installed, archives, "x86_64", pins)
                self.assertEqual(list(installed.iterdir()), [])
                asset.write_bytes(original)
        workflows.install(installed, archives, "x86_64", pins)
        self.assertTrue((installed / "actionlint").is_file())
        self.assertTrue((installed / "shellcheck").is_file())

    def test_archive_must_match_digest_and_contain_the_exact_regular_member(self) -> None:
        archive = self.root / "archive.tar.gz"
        binary = self.root / "shellcheck"
        with tarfile.open(archive, "w:gz") as contents:
            member = tarfile.TarInfo("expected/shellcheck")
            member.size = 4
            contents.addfile(member, io.BytesIO(b"tool"))
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            workflows._extract(archive, "a" * 64, member.name, binary)
        with self.assertRaisesRegex(ValueError, "one regular, nonempty"):
            workflows._extract(archive, digest, "other/shellcheck", binary)
        self.assertFalse(binary.exists())
        workflows._extract(archive, digest, member.name, binary)
        self.assertEqual(binary.read_bytes(), b"tool")
        self.assertEqual(binary.stat().st_mode & 0o777, 0o755)

    def test_lock_rejects_drift_missing_and_duplicate_assets(self) -> None:
        with self.assertRaisesRegex(ValueError, "Caller actionlint version .* differs"):
            workflows.load_pins(LOCK, VERSION, "99.0.0")
        with self.assertRaisesRegex(ValueError, "actionlint archive releases .* differ"):
            workflows.load_pins(LOCK, "99.0.0", "99.0.0")
        text = LOCK.read_text()
        shell_release, shell_digest = self.pins["shellcheck", "arm64"]
        arm_entry = f"shellcheck arm64 {shell_release} {shell_digest}"
        lock = self.root / LOCK.name
        for contents, error in (
            (text.replace(arm_entry + "\n", ""), "both AMD64 and ARM64"),
            (text + arm_entry + "\n", "Duplicate shellcheck arm64"),
            (
                text.replace(arm_entry, f"shellcheck arm64 v99.0.0 {shell_digest}"),
                "ShellCheck archive releases .* match",
            ),
        ):
            lock.write_text(contents)
            with self.assertRaisesRegex(ValueError, error):
                workflows.load_pins(lock, VERSION)

    def test_renovate_owns_each_archive_and_actionlint_version_once(self) -> None:
        config = json.loads((workflows.ROOT / ".github/renovate.json").read_text())
        packages = {"actionlint": "rhysd/actionlint", "shellcheck": "koalaman/shellcheck"}
        versions = (CONFIG_PATH, Path(".github/workflows/ci.yml"), Path(".github/workflows/publish-images.yml"))
        entries = []
        for path in (*versions, workflows.LOCK_PATH):
            source = (workflows.ROOT / path).read_text()
            for manager in config["customManagers"]:
                package = manager.get("packageNameTemplate", manager.get("depNameTemplate"))
                if package not in packages.values():
                    continue
                if any(re.fullmatch(pattern[1:-1], path.as_posix()) for pattern in manager["managerFilePatterns"]):
                    for pattern in manager["matchStrings"]:
                        matches = re.finditer(pattern.replace("(?<", "(?P<"), source)
                        entries.extend(
                            (path, package, manager["datasourceTemplate"], match.groupdict()) for match in matches
                        )
        expected = [(path, packages["actionlint"], "github-releases", {"currentValue": VERSION}) for path in versions]
        expected.extend(
            (
                workflows.LOCK_PATH,
                packages[tool],
                "github-release-attachments",
                {"depType": arch, "currentValue": release, "currentDigest": digest},
            )
            for (tool, arch), (release, digest) in self.pins.items()
        )
        self.assertCountEqual(entries, expected)
