"""Exercise the isolated diagnostic contract with event, Git and executable fixtures."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

from scripts import ci_cosign_diagnostic as diagnostic

ROOT = Path(__file__).resolve().parents[1]
BASE = "131533a9b3579271e6a0dbbf201593178f8f2464"
TOPIC, TESTED, TREE = (letter * 40 for letter in "abc")
DIGEST = "51c91de4d1a42872db0067b48518175e8cb08f6c1d53c21bdc8cb1c552f53afe"
EVENT = {
    "action": "opened",
    "number": 1042,
    "repository": {"id": 1275248129, "default_branch": "main"},
    "sender": {"id": 1497405},
    "pull_request": {
        "number": 1042,
        "draft": True,
        "state": "open",
        "auto_merge": None,
        "user": {"id": 1497405},
        "base": {"repo": {"id": 1275248129}, "ref": "main", "sha": BASE},
        "head": {"repo": {"id": 1275248129}, "ref": "TheRealBecks/issue1004-cosign-diagnostic-131533a9", "sha": TOPIC},
        "body": f"containers-cosign-diagnostic-v1 {TOPIC} {TREE}\n\nOne isolated diagnostic.",
    },
}
ENV = {
    "GITHUB_EVENT_NAME": "pull_request",
    "GITHUB_SERVER_URL": "https://github.com",
    "GITHUB_REPOSITORY_ID": "1275248129",
    "GITHUB_ACTOR_ID": "1497405",
    "GITHUB_REF": "refs/pull/1042/merge",
    "GITHUB_RUN_ID": "123456",
    "GITHUB_RUN_ATTEMPT": "1",
    "GITHUB_SHA": TESTED,
    "RUNNER_OS": "Linux",
    "RUNNER_ARCH": "X64",
    "RUNNER_ENVIRONMENT": "github-hosted",
}
IDENTITY = {
    "--is-shallow-repository": b"false",
    "HEAD": TESTED.encode(),
    TESTED: f"{TESTED} {BASE} {TOPIC}".encode(),
    TOPIC: f"{TOPIC} {BASE}".encode(),
    f"{TOPIC}^{{tree}}": TREE.encode(),
    f"{TESTED}^{{tree}}": TREE.encode(),
}
DELTA = (
    (".github/workflow-templates/ci.yml.j2", "M"),
    (".github/workflows/ci.yml", "M"),
    ("scripts/ci_cosign_diagnostic.py", "A"),
    ("tests/test_ci_cosign_diagnostic.py", "A"),
)
RAW = b"".join(
    (
        f":{'100644' if status == 'M' else '000000'} 100644 "
        f"{('1' if status == 'M' else '0') * 40} {'2' * 40} {status}\0{path}\0"
    ).encode()
    for path, status in DELTA
)


def ticket(event: dict | None = None, env: dict | None = None, **git_overrides: bytes | None) -> str | None:
    """Evaluate the live guard against the inert event and Git fixtures."""
    replies = IDENTITY | {"diff-tree": RAW} | git_overrides

    def git(*args: str) -> bytes:
        value = replies[args[0] if args[0] == "diff-tree" else args[-1]]
        if value is None:
            raise subprocess.CalledProcessError(1, args)
        return value

    return diagnostic.diagnostic_ticket(EVENT if event is None else event, ENV if env is None else env, git)


class DiagnosticGateTests(unittest.TestCase):
    def test_exact_draft_preview_returns_run_binding(self) -> None:
        digest = hashlib.sha256(json.dumps(EVENT, sort_keys=True).encode()).hexdigest()
        self.assertEqual(ticket(), f"123456:1:1042:{BASE}:{TOPIC}:{TESTED}:{TREE}:{digest}")

    def test_wrong_event_repository_opener_or_source_rejects(self) -> None:
        for key, value in (
            ("GITHUB_EVENT_NAME", "merge_group"),
            ("GITHUB_EVENT_NAME", "push"),
            ("GITHUB_EVENT_NAME", "schedule"),
            ("GITHUB_EVENT_NAME", "workflow_dispatch"),
            ("GITHUB_EVENT_NAME", "pull_request_target"),
            ("GITHUB_RUN_ATTEMPT", "2"),
            ("GITHUB_RUN_ID", ""),
            ("GITHUB_REPOSITORY_ID", "1"),
            ("GITHUB_ACTOR_ID", "1"),
            ("GITHUB_REF", "refs/pull/1043/merge"),
            ("GITHUB_SHA", TOPIC),
        ):
            with self.subTest(key=key, value=value):
                self.assertIsNone(ticket(env=ENV | {key: value}))
        for path, value in (
            (("action",), "synchronize"),
            (("action",), "reopened"),
            (("action",), "ready_for_review"),
            (("sender", "id"), 1),
            (("repository", "default_branch"), "test"),
            (("pull_request", "user", "id"), 1),
            (("pull_request", "draft"), False),
            (("pull_request", "number"), 1043),
            (("pull_request", "auto_merge"), {}),
            (("pull_request", "head", "repo", "id"), 1),
            (("pull_request", "head", "ref"), "other"),
            (("pull_request", "head", "sha"), TESTED),
            (("pull_request", "base", "sha"), TESTED),
            (("pull_request", "base", "ref"), "other"),
            (("pull_request", "body"), None),
            (("pull_request", "body"), f"containers-cosign-diagnostic-v1 {TOPIC} {TESTED}"),
        ):
            with self.subTest(path=path, value=value):
                event = copy.deepcopy(EVENT)
                current = event
                for component in path[:-1]:
                    current = current[component]
                current[path[-1]] = value
                self.assertIsNone(ticket(event))

    def test_wrong_git_preview_or_delta_rejects(self) -> None:
        for key, value in (
            ("HEAD", TOPIC.encode()),
            ("--is-shallow-repository", b"true"),
            (TESTED, f"{TESTED} {TOPIC} {BASE}".encode()),
            (TOPIC, f"{TOPIC} {TESTED}".encode()),
            (f"{TESTED}^{{tree}}", TOPIC.encode()),
            (f"{TOPIC}^{{tree}}", TESTED.encode()),
            ("diff-tree", None),
            ("diff-tree", RAW.replace(b"100644 100644", b"100755 100644", 1)),
            ("diff-tree", RAW.replace(b" M\0", b" R\0", 1)),
            ("diff-tree", RAW + RAW),
            ("diff-tree", RAW.replace(b"tests/test_ci_cosign_diagnostic.py", b"tests/other.py")),
        ):
            with self.subTest(key=key, value=value):
                self.assertIsNone(ticket(**{key: value}))


class DiagnosticJobTests(unittest.TestCase):
    def setUp(self) -> None:
        workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_bytes())
        self.jobs = workflow["jobs"]
        self.job = self.jobs["cosign-diagnostic"]
        self.prepare, self.install, self.exercise, self.cleanup = self.job["steps"]
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        event_path = self.root / "event.json"
        event_path.write_text(json.dumps(EVENT))
        self.output = self.root / "output"
        self.env = ENV | {
            "PATH": os.defpath,
            "RUNNER_TEMP": tmp.name,
            "GITHUB_OUTPUT": str(self.output),
            "GITHUB_EVENT_PATH": str(event_path),
            "TICKET": ticket() or "",
        }

    def test_diagnostic_preserves_ordinary_gates_and_pins_installer(self) -> None:
        self.assertEqual(self.job["permissions"], {})
        self.assertEqual(self.job["timeout-minutes"], 10)
        self.assertEqual(self.job["runs-on"], "ubuntu-26.04")
        self.assertEqual(self.job["needs"], "validate")
        self.assertEqual(self.jobs["plan"]["if"], "needs.validate.outputs.profile == 'full'")
        self.assertEqual(set(self.jobs["required-ci"]["needs"]), {"validate", "plan", "payloads", "smoke-build"})
        validate = self.jobs["validate"]
        gate = next(step for step in validate["steps"] if step.get("id") == "cosign-diagnostic")
        self.assertTrue(gate["continue-on-error"])
        self.assertIn("steps.cosign-diagnostic.outcome == 'success'", validate["outputs"]["cosign-diagnostic"])
        self.assertEqual(
            [step["uses"] for step in self.job["steps"] if "uses" in step],
            ["sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab"],
        )
        self.assertEqual(
            self.install["with"],
            {
                "cosign-release": "v3.1.7",
                "install-dir": "${{ steps.fixture.outputs.path }}/bin",
                "use-sudo": "false",
                "curl-retries": "0",
            },
        )
        self.assertEqual(self.cleanup["if"], "always() && steps.fixture.outputs.path != ''")

    def test_prepare_rejects_wrong_run_or_event_before_installer(self) -> None:
        for key, value in (
            ("GITHUB_RUN_ID", "234567"),
            ("GITHUB_RUN_ATTEMPT", "2"),
            ("GITHUB_SHA", TOPIC),
            ("RUNNER_ARCH", "ARM64"),
            ("RUNNER_ENVIRONMENT", "self-hosted"),
            ("TICKET", ""),
            ("TICKET", self.env["TICKET"].replace(TREE, "d" * 40)),
        ):
            with self.subTest(key=key, value=value):
                self.assertNotEqual(self.shell(self.prepare, **{key: value}).returncode, 0)
                self.assertFalse(self.output.exists())
                self.assertFalse(list(self.root.glob("containers-cosign.*")))
        event_path = Path(self.env["GITHUB_EVENT_PATH"])
        event_path.write_text(json.dumps(EVENT | {"action": "synchronize"}))
        self.assertNotEqual(self.shell(self.prepare).returncode, 0)
        event_path.write_text(json.dumps(EVENT | {"extra": "different event, same run inputs"}))
        self.assertNotEqual(self.shell(self.prepare).returncode, 0)

    def test_cleanup_covers_install_step_failure(self) -> None:
        fixture = self.prepared_fixture()
        (fixture / "bin/partial-download").touch()
        self.assertEqual(self.shell(self.cleanup, FIXTURE=str(fixture)).returncode, 0)
        self.assertFalse(fixture.exists())

    def test_binary_and_local_fixture_contract_with_inert_executable(self) -> None:
        for scenario in (
            "success",
            "wrong-digest",
            "wrong-version",
            "general-failure",
            "accepted-alteration",
            "restore-failure",
        ):
            with self.subTest(scenario=scenario):
                fixture = self.prepared_fixture()
                binary = fixture / "bin/cosign"
                binary.write_text(_fake_cosign(scenario))
                binary.chmod(0o755)
                source = self.exercise["run"]
                if scenario != "wrong-digest":
                    self.assertIn(DIGEST, source)
                    source = source.replace(DIGEST, hashlib.sha256(binary.read_bytes()).hexdigest())
                sentinel = "fixture"
                result = self.shell(
                    {"run": source}, FIXTURE=str(fixture), GH_TOKEN=sentinel, ACTIONS_ID_TOKEN_REQUEST_TOKEN=sentinel
                )
                self.assertEqual(result.returncode == 0, scenario == "success", result.stderr)
                self.assertEqual((fixture / "invoked").exists(), scenario != "wrong-digest")
                self.assertEqual(
                    (fixture / "fixture.sigstore.json").exists(), scenario not in {"wrong-digest", "wrong-version"}
                )
                self.assertEqual(self.shell(self.cleanup, FIXTURE=str(fixture)).returncode, 0)
                self.assertFalse(fixture.exists())

    def prepared_fixture(self) -> Path:
        self.output.unlink(missing_ok=True)
        self.assertEqual(self.shell(self.prepare).returncode, 0)
        return Path(self.output.read_text().strip().removeprefix("path="))

    def shell(self, step: dict, **overrides: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603 - Execute only the reviewed shell steps against inert fixtures.
            ["/bin/bash", "-c", step["run"]], env=self.env | overrides, text=True, capture_output=True, check=False
        )


def _fake_cosign(scenario: str) -> str:
    # Copies and compares fixture bytes. It never uses an installer or signs anything.
    return f"""#!/bin/bash
set -eu
[[ -z "${{GH_TOKEN+x}}" && -z "${{ACTIONS_ID_TOKEN_REQUEST_TOKEN+x}}" && "$HOME" == "$PWD" ]]
touch invoked
case "$*" in
  version) printf 'GitVersion: %s\\n' '{"v3.1.4" if scenario == "wrong-version" else "v3.1.7"}' ;;
  generate-key-pair) touch cosign.key cosign.pub ;;
  'sign-blob --key cosign.key --bundle fixture.sigstore.json --use-signing-config=false --tlog-upload=false blob')
    [[ -f cosign.key ]]; cp blob fixture.sigstore.json ;;
  'verify-blob --key cosign.pub --bundle fixture.sigstore.json --insecure-ignore-tlog=true blob')
    [[ -f cosign.pub ]]
    if cmp -s fixture.sigstore.json blob; then
        [[ '{scenario}' != restore-failure || ! -f altered ]]
    else
        touch altered
        case '{scenario}' in
          accepted-alteration) exit 0 ;;
          general-failure) echo 'could not open bundle' >&2; exit 1 ;;
          *) printf '%s%s\\n' 'failed to verify signature: could not verify message: ' \\
               'invalid signature when validating ASN.1 encoded signature' >&2; exit 1 ;;
        esac
    fi ;;
  *) exit 2 ;;
esac
"""
