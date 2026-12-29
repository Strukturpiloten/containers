"""PR jobs build the synthetic merge checkout and label that same revision."""

from __future__ import annotations

import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import yaml

from scripts import container_engine as engine

ROOT = Path(__file__).resolve().parents[1]
PR_HEAD = "github.event.pull_request.head.sha"
MERGE_GROUP_HEAD = "github.event.merge_group.head_sha"


def _validation_selector(workflow: dict) -> dict:
    return next(step for step in workflow["jobs"]["validate"]["steps"] if step.get("id") == "validation-profile")


class PullRequestSourceIdentityTests(unittest.TestCase):
    def test_merge_queue_runs_required_ci_against_the_queue_revision(self) -> None:
        workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
        # PyYAML's YAML 1.1 loader treats the unquoted workflow key 'on' as True.
        self.assertEqual(workflow[True]["merge_group"]["types"], ["checks_requested"])
        before = "${{ github.event.merge_group.base_sha || github.event.pull_request.base.sha || '' }}"
        selector_inputs = _validation_selector(workflow)["env"]
        event_bases = {
            "PR_BASE_SHA": "github.event.pull_request.base.sha",
            "PR_BASE_REF": "github.event.pull_request.base.ref",
            "MERGE_GROUP_BASE_SHA": "github.event.merge_group.base_sha",
            "MERGE_GROUP_BASE_REF": "github.event.merge_group.base_ref",
        }
        for field, context in event_bases.items():
            self.assertEqual(selector_inputs[field], f"${{{{ {context} }}}}")
        self.assertNotIn("BEFORE", selector_inputs)
        self.assertNotIn("BASE_REF", selector_inputs)
        for job, step_name in (
            ("validate", "Validate repository"),
            ("plan", "Create build plan"),
        ):
            with self.subTest(job=job, step_name=step_name):
                step = next(step for step in workflow["jobs"][job]["steps"] if step.get("name") == step_name)
                self.assertEqual(step["env"]["BEFORE"], before)
                if job == "plan":
                    self.assertEqual(step["env"]["SOURCE_SHA"], "${{ github.sha }}")
        required = workflow["jobs"]["required-ci"]
        consumer = workflow["jobs"]["cosign-release"]["steps"][0]
        for step in (consumer, required["steps"][0]):
            for variable, field in (("BEFORE", "SHA"), ("BASE_REF", "REF")):
                expected = (
                    "${{ (github.event_name == 'pull_request' && " + event_bases[f"PR_BASE_{field}"] + ") || "
                    "(github.event_name == 'merge_group' && " + event_bases[f"MERGE_GROUP_BASE_{field}"] + ") || '' }}"
                )
                self.assertEqual(step["env"][variable], expected)
        self.assertEqual(required["name"], "Required CI")
        self.assertEqual(required["if"], "${{ always() }}")
        self.assertEqual(set(required["needs"]), {"validate", "cosign-release", "plan", "payloads", "smoke-build"})
        self.assertEqual(workflow["permissions"], {})
        for job in workflow["jobs"].values():
            self.assertNotIn("write", job.get("permissions", {}).values())

    def test_pr_plan_and_payload_use_merge_sha_without_overriding_checkout_ref(self) -> None:
        paths = (
            (".github/workflow-templates/ci.yml.j2", "SOURCE_SHA: ${{ github.sha }}"),
            (".github/workflows/ci.yml", "SOURCE_SHA: ${{ github.sha }}"),
            (".github/workflow-templates/build-one-payload.yml.j2", "SOURCE_REVISION: ${{ github.sha }}"),
            (".github/workflows/build-one-payload.yml", "SOURCE_REVISION: ${{ github.sha }}"),
        )
        for relative, expected in paths:
            with self.subTest(path=relative):
                source = (ROOT / relative).read_text()
                self.assertIn(expected, source)
                for key, expression in (("PR_HEAD", PR_HEAD), ("MERGE_GROUP_HEAD", MERGE_GROUP_HEAD)):
                    if Path(relative).name in {"ci.yml", "ci.yml.j2"}:
                        evidence = f"${{{{ {expression} }}}}"
                        selector = _validation_selector(yaml.safe_load(source))
                        self.assertEqual(selector["env"][key], evidence)
                        # Permit one canonical selector input and inspect every other reference as before.
                        source = source.replace(f"\n          {key}: {evidence}\n", "\n", 1)
                    self.assertNotIn(expression, source)
        for relative, jobs in (
            (".github/workflows/ci.yml", ("plan", "smoke-build")),
            (".github/workflows/build-one-payload.yml", ("build",)),
        ):
            workflow = yaml.safe_load((ROOT / relative).read_text())
            for job in jobs:
                with self.subTest(workflow=relative, job=job):
                    checkout = next(
                        step for step in workflow["jobs"][job]["steps"] if "actions/checkout@" in step.get("uses", "")
                    )
                    self.assertNotIn("ref", checkout.get("with", {}))

    def test_architecture_build_rejects_mismatched_plan_before_running_builder(self) -> None:
        merge_sha = "b" * 40
        head_sha = "a" * 40
        args = SimpleNamespace(entry_json='{"name":"fixture","arch":"amd64"}', plan="unused-plan.json")
        with (
            patch.object(engine, "_entry", return_value=("fixture", "amd64")),
            patch.object(engine, "_github_context", return_value=SimpleNamespace()),
            patch.object(engine, "_load_json", return_value={"sourceRevision": head_sha}),
            patch.object(engine, "_plan_image", return_value={}),
            patch.object(engine, "_run", return_value=merge_sha),
            patch.object(engine, "_source_timestamp") as timestamp,
            self.assertRaisesRegex(engine.ContainerEngineError, "does not match checkout HEAD"),
        ):
            engine._command_build_arch_image(args)
        timestamp.assert_not_called()

    def test_plan_and_build_guard_reject_head_sha_for_merge_checkout(self) -> None:
        merge_sha = "b" * 40
        head_sha = "a" * 40
        with patch.object(engine, "_run", return_value=merge_sha):
            with self.assertRaisesRegex(engine.ContainerEngineError, "does not match checkout HEAD"):
                engine._require_checkout_revision(head_sha)
            engine._require_checkout_revision(merge_sha)


if __name__ == "__main__":
    unittest.main()
