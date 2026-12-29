"""Exercise both Cosign event graphs with inert Git and consumer fixtures."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

from scripts import ci_validation

ROOT = Path(__file__).resolve().parents[1]
BASE, TOPIC, TESTED, TREE = (letter * 40 for letter in "abcd")
OLD, NEW = (letter * 40 for letter in "ef")
ACTION = ".github/actions/publish-image/action.yml"
BEFORE = b"""runs:
  using: composite
  steps:
    - name: Install Cosign
      uses: sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab # v4.1.4
      with:
        cosign-release: v3.1.4
"""
AFTER = BEFORE.replace(b"cosign-release: v3.1.4", b"cosign-release: v3.1.7")
DELTA = f":100644 100644 {OLD} {NEW} M\0{ACTION}\0".encode()
APPROVED_DIGEST = "51c91de4d1a42872db0067b48518175e8cb08f6c1d53c21bdc8cb1c552f53afe"
QUALIFICATION = ("v3.1.7", "486746755", "896918533", APPROVED_DIGEST)
EVENT_REFS = {"pull_request": "main", "merge_group": "refs/heads/main"}
RUN_ENV = {
    "GITHUB_REPOSITORY_ID": "1275248129",
    "BEFORE": BASE,
    "GITHUB_SHA": TESTED,
    "GITHUB_RUN_ID": "123456",
    "GITHUB_RUN_ATTEMPT": "1",
}


def _scope(event: str) -> str:
    return f"1275248129:{event}:{BASE}:{TESTED}:123456:1:{TREE}"


def _event_bases(event: str) -> dict[str, str]:
    return {
        "PR_BASE_SHA": BASE if event == "pull_request" else "",
        "PR_BASE_REF": "main" if event == "pull_request" else "",
        "MERGE_GROUP_BASE_SHA": BASE if event == "merge_group" else "",
        "MERGE_GROUP_BASE_REF": "refs/heads/main" if event == "merge_group" else "",
    }


class SelectionTests(unittest.TestCase):
    def select(
        self,
        event: str,
        *,
        delta: bytes = DELTA,
        old: bytes = BEFORE,
        after: bytes = AFTER,
        git_overrides: dict | None = None,
        **context: str,
    ) -> str:
        pr = event == "pull_request"
        env = (
            RUN_ENV
            | _event_bases(event)
            | {
                "REPOSITORY_ID": "1275248129",
                "EVENT_REPOSITORY_ID": "1275248129",
                "DEFAULT_BRANCH": "main",
                "PR_BASE_REPOSITORY_ID": "1275248129" if pr else "",
                "PR_HEAD": TOPIC if pr else "",
                "EVENT_ACTION": "opened" if pr else "checks_requested",
                "MERGE_GROUP_HEAD": "" if pr else TESTED,
            }
        )
        replies = {
            "--is-shallow-repository": b"false",
            "HEAD": TESTED.encode(),
            f"{BASE}^{{commit}}": BASE.encode(),
            f"{TESTED}^1": BASE.encode(),
            "merge-base": b"",
            "diff-tree": delta,
            "rev-list": f"{TESTED} {BASE}{' ' + TOPIC if pr else ''}".encode(),
            f"{TESTED}^{{tree}}": TREE.encode(),
            OLD: old,
            NEW: after,
        }
        replies.update(git_overrides or {})

        def git_fixture(_root: Path, *args: str) -> subprocess.CompletedProcess[bytes]:
            key = args[0] if args[0] in {"merge-base", "diff-tree", "rev-list"} else args[-1]
            reply = replies[key]
            if reply is None:
                raise subprocess.CalledProcessError(1, args)
            return subprocess.CompletedProcess(args, 0, stdout=reply)

        with patch.dict(os.environ, env | context), patch.object(ci_validation, "_git", side_effect=git_fixture):
            return ci_validation.cosign_release_profile(ROOT, event, BASE, TESTED)

    def test_exact_release_selects_both_tested_graphs_with_distinct_proofs(self) -> None:
        for event, parents in (("pull_request", [TESTED, BASE, TOPIC]), ("merge_group", [TESTED, BASE])):
            with self.subTest(event=event):
                scope = _scope(event)
                proof = json.dumps([scope.split(":"), QUALIFICATION, parents, DELTA.hex()])
                expected = ":".join(
                    ("cosign-release", *QUALIFICATION, scope, hashlib.sha256(proof.encode()).hexdigest())
                )
                self.assertEqual(self.select(event), expected)

    def test_wrong_event_repository_or_parent_graph_uses_full(self) -> None:
        self.assertEqual(self.select("push"), "full")
        self.assertEqual(self.select("workflow_dispatch"), "full")
        for event, ref in EVENT_REFS.items():
            own, other = ("PR", "MERGE_GROUP") if event == "pull_request" else ("MERGE_GROUP", "PR")
            for context in (
                {"REPOSITORY_ID": "1"},
                {"EVENT_REPOSITORY_ID": ""},
                {"DEFAULT_BRANCH": "other"},
                {f"{own}_BASE_REF": "topic"},
                {f"{own}_BASE_SHA": "", f"{other}_BASE_SHA": BASE},
                {f"{own}_BASE_REF": "", f"{other}_BASE_REF": ref},
                {f"{own}_BASE_SHA": TOPIC},
                {f"{other}_BASE_SHA": TOPIC},
                {"GITHUB_RUN_ID": ""},
                {"GITHUB_RUN_ATTEMPT": "0"},
                {"PR_HEAD": ""} if event == "pull_request" else {"MERGE_GROUP_HEAD": TOPIC},
                {"PR_HEAD": TREE} if event == "pull_request" else {"PR_HEAD": TOPIC},
                {"PR_BASE_REPOSITORY_ID": "1"} if event == "pull_request" else {"EVENT_ACTION": "opened"},
                {"MERGE_GROUP_HEAD": TESTED} if event == "pull_request" else {"PR_BASE_REPOSITORY_ID": "1275248129"},
            ):
                with self.subTest(event=event, context=context):
                    self.assertEqual(self.select(event, **context), "full")
            for override in (
                {"--is-shallow-repository": b"true"},
                {"HEAD": TOPIC.encode()},
                {"merge-base": None},
                {f"{BASE}^{{commit}}": b""},
                {"rev-list": f"{TESTED} {TOPIC} {BASE}".encode()},
                {"rev-list": f"{TESTED} {BASE}{'' if event == 'pull_request' else ' ' + TOPIC}".encode()},
                {"diff-tree": None},
                {NEW: None},
                {f"{TESTED}^{{tree}}": b""},
            ):
                with self.subTest(event=event, override=override):
                    self.assertEqual(self.select(event, git_overrides=override), "full")

    def test_mixed_drift_and_unqualified_release_use_full(self) -> None:
        for event in EVENT_REFS:
            for delta in (
                b"",
                DELTA + f":100644 100644 {OLD} {NEW} M\0README.md\0".encode(),
                # #991 changed the publisher installer and Pages template/output together.
                DELTA
                + b"".join(
                    f":100644 100644 {OLD} {NEW} M\0{p}\0".encode()
                    for p in (".github/workflow-templates/documentation.yml.j2", ".github/workflows/documentation.yml")
                ),
                DELTA + f":100644 100644 {OLD} {NEW} M\0.github/workflows/ci.yml\0".encode(),
                DELTA.replace(b"100644 100644", b"100644 100755"),
                DELTA.replace(b" M\0", b" A\0"),
                DELTA.replace(b" M\0", b" R100\0") + b"elsewhere\0",
                DELTA.replace(ACTION.encode(), b"other.yml"),
            ):
                with self.subTest(event=event, delta=delta):
                    self.assertEqual(self.select(event, delta=delta), "full")
            for after in (
                BEFORE,
                AFTER.replace(b"v3.1.7", b"v3.1.8"),
                AFTER.replace(b"v3.1.7", b"v4.1.7"),
                AFTER.replace(b"v3.1.7", b"v3.1.7-rc.1"),
                AFTER.replace(b"881c63bd", b"001c63bd"),
                AFTER + b"# edit\n",
            ):
                with self.subTest(event=event, after=after[-30:]):
                    self.assertEqual(self.select(event, after=after), "full")
            self.assertEqual(self.select(event, old=BEFORE.replace(b"v3.1.4", b"v3.1.5")), "full")


class WorkflowContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.jobs = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_bytes())["jobs"]

    def test_caller_requires_exact_qualification_on_both_events(self) -> None:
        selector = next(step for step in self.jobs["validate"]["steps"] if step.get("id") == "validation-profile")
        git = """git() {
          case "$2" in
            cat-file) return 0 ;;
            show) printf '# planner fixture\\n' ;;
            *) return 2 ;;
          esac
        }
        python3() { [[ "$1" == -I && -f "$2" ]] && printf '%s\\n' "${PLANNER_OUTPUT}"; }
        """
        for event in EVENT_REFS:
            binding = f"{_scope(event)}:{'1' * 64}"
            approved = ":".join(("cosign-release", *QUALIFICATION, binding))
            candidates = (
                ("full", "profile=full\n"),
                (approved, f"consumer-binding={binding}\nprofile=cosign-release\n"),
                (approved.replace("v3.1.7", "v3.1.8"), "profile=full\n"),
                (approved.replace("486746755", ""), "profile=full\n"),
                (approved.replace("896918533", "1"), "profile=full\n"),
                (approved.replace(APPROVED_DIGEST, "a" * 64), "profile=full\n"),
                (approved.replace(event, "push"), "profile=full\n"),
                ("cosign-release", "profile=full\n"),
            )
            for planner_output, expected in candidates:
                with self.subTest(event=event, planner_output=planner_output), tempfile.TemporaryDirectory() as tmp:
                    output = Path(tmp) / "outputs"
                    env = (
                        RUN_ENV
                        | _event_bases(event)
                        | {
                            "GITHUB_EVENT_NAME": event,
                            "RUNNER_TEMP": tmp,
                            "GITHUB_OUTPUT": str(output),
                            "DEFAULT_BRANCH": "main",
                            "PLANNER_OUTPUT": planner_output,
                        }
                    )
                    result = self.run_shell(git + selector["run"], env)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(output.read_text(), expected)

    def test_required_ci_demands_same_run_success_for_both_events(self) -> None:
        gate = self.jobs["required-ci"]["steps"][0]["run"]
        for event, ref in EVENT_REFS.items():
            binding = f"{_scope(event)}:{'1' * 64}"
            env = RUN_ENV | {
                "GITHUB_EVENT_NAME": event,
                "BASE_REF": ref,
                "VALIDATION_PROFILE": "cosign-release",
                "VALIDATE_RESULT": "success",
                "PLAN_RESULT": "skipped",
                "SMOKE_RESULT": "skipped",
                "PAYLOAD_RESULT": "skipped",
                "COSIGN_RESULT": "success",
                "COSIGN_BINDING": binding,
                "EXPECTED_BINDING": binding,
            }
            self.assertEqual(self.run_shell(gate, env).returncode, 0)
            for key, invalid in (
                ("GITHUB_EVENT_NAME", "merge_group" if event == "pull_request" else "pull_request"),
                ("GITHUB_RUN_ID", "234567"),
                ("GITHUB_RUN_ATTEMPT", "2"),
                ("GITHUB_SHA", TOPIC),
                ("BEFORE", TOPIC),
                ("BEFORE", ""),
                ("BASE_REF", ""),
                ("BASE_REF", EVENT_REFS["merge_group" if event == "pull_request" else "pull_request"]),
                ("COSIGN_RESULT", "failure"),
                ("COSIGN_RESULT", "cancelled"),
                ("COSIGN_RESULT", "skipped"),
                ("COSIGN_RESULT", ""),
                ("VALIDATE_RESULT", "failure"),
                ("PLAN_RESULT", "success"),
                ("SMOKE_RESULT", "success"),
                ("PAYLOAD_RESULT", "success"),
                ("EXPECTED_BINDING", ""),
                ("COSIGN_BINDING", ""),
                ("COSIGN_BINDING", f"{_scope(event)}:{'2' * 64}"),
            ):
                with self.subTest(event=event, key=key, invalid=invalid):
                    self.assertNotEqual(self.run_shell(gate, env | {key: invalid}).returncode, 0)

    def test_isolated_consumer_digest_integrity_and_audited_cleanup(self) -> None:
        job = self.jobs["cosign-release"]
        self.assertEqual(job["permissions"], {})
        self.assertEqual(job["timeout-minutes"], 10)
        prepare, installer, exercise, cleanup = job["steps"]
        self.assertEqual(
            [step["uses"] for step in job["steps"] if "uses" in step],
            ["sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab"],
        )
        self.assertEqual(
            installer["with"],
            {
                "cosign-release": "v3.1.7",
                "install-dir": "${{ steps.fixture.outputs.path }}/bin",
                "use-sudo": "false",
                "curl-retries": "0",
            },
        )
        self.assertEqual(job["outputs"]["binding"], "${{ steps.cleanup.outputs.binding }}")
        self.assertEqual(cleanup["if"], "always() && steps.fixture.outputs.path != ''")
        for event in EVENT_REFS:
            self.exercise_event(event, prepare["run"], exercise["run"], cleanup["run"])

    def exercise_event(self, event: str, prepare: str, exercise: str, cleanup: str) -> None:
        scenarios = (
            "success",
            "wrong-digest",
            "wrong-version",
            "bad-tamper",
            "generic-error",
            "bad-restore",
            "install-failure",
        )
        for scenario in scenarios:
            with self.subTest(event=event, scenario=scenario), tempfile.TemporaryDirectory() as tmp:
                binding = f"{_scope(event)}:{'1' * 64}"
                output = Path(tmp) / "output"
                env = RUN_ENV | {
                    "GITHUB_EVENT_NAME": event,
                    "BASE_REF": EVENT_REFS[event],
                    "RUNNER_TEMP": tmp,
                    "GITHUB_OUTPUT": str(output),
                    "BINDING": binding,
                    "RUNNER_OS": "Linux",
                    "RUNNER_ARCH": "X64",
                    "RUNNER_ENVIRONMENT": "github-hosted",
                    "GH_TOKEN": "fixture",
                    "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "fixture",
                }
                for invalid in ({"GITHUB_RUN_ATTEMPT": "2"}, {"BEFORE": ""}, {"BEFORE": TOPIC}, {"BASE_REF": "topic"}):
                    failed = self.run_shell(prepare, env | invalid)
                    self.assertNotEqual(failed.returncode, 0)
                    self.assertFalse(output.exists())
                result = self.run_shell(prepare, env)
                self.assertEqual(result.returncode, 0, result.stderr)
                fixture = Path(output.read_text().strip().removeprefix("path="))
                output.unlink()
                succeeded = False
                if scenario != "install-failure":
                    binary = fixture / "bin/cosign"
                    binary.write_text(_fake_cosign(scenario))
                    binary.chmod(0o755)
                    command = (
                        exercise
                        if scenario == "wrong-digest"
                        else exercise.replace(APPROVED_DIGEST, hashlib.sha256(binary.read_bytes()).hexdigest())
                    )
                    succeeded = self.run_shell(command, env | {"FIXTURE": str(fixture)}).returncode == 0
                    self.assertEqual(succeeded, scenario == "success")
                    self.assertEqual((fixture / "invoked").exists(), scenario != "wrong-digest")
                else:
                    (fixture / "bin/partial-download").touch()
                result = self.run_shell(
                    cleanup,
                    env
                    | {
                        "FIXTURE": str(fixture),
                        "EXERCISE_OUTCOME": "success" if succeeded else "failure",
                    },
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertFalse(fixture.exists())
                if succeeded:
                    self.assertEqual(output.read_text(), f"binding={binding}\n")
                else:
                    self.assertFalse(output.exists())

    def run_shell(self, source: str, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603 - Execute reviewed shell against inert fixtures.
            ["/bin/bash", "-c", source], env=env, text=True, capture_output=True, check=False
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
        [[ '{scenario}' != bad-restore || ! -f altered ]]
    else
        touch altered
        case '{scenario}' in
          bad-tamper) exit 0 ;;
          generic-error) echo 'could not open bundle' >&2; exit 1 ;;
          *) printf '%s%s\\n' 'failed to verify signature: could not verify message: ' \\
               'invalid signature when validating ASN.1 encoded signature' >&2; exit 1 ;;
        esac
    fi ;;
  *) exit 2 ;;
esac
"""
