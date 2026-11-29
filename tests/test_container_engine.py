"""Unit tests for dependency planning and release validation."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from scripts import container_engine as engine

DIGEST = f"sha256:{'a' * 64}"


def _options() -> engine.PlanOptions:
    return engine.PlanOptions(
        event_name="push",
        ref_name="main",
        default_branch="main",
        before="b" * 40,
        sha="c" * 40,
        max_stages=None,
    )


class CommandRetryTests(unittest.TestCase):
    @staticmethod
    def _result(returncode: int, *, stdout: str = "", stderr: str = "") -> SimpleNamespace:
        return SimpleNamespace(returncode=returncode, stdout=stdout, stderr=stderr)

    def test_external_command_retries_after_configured_delay(self) -> None:
        with (
            patch.object(
                engine.subprocess,
                "run",
                side_effect=[self._result(1, stderr="temporary failure"), self._result(0, stdout="digest\n")],
            ) as run,
            patch.object(engine.time, "sleep") as sleep,
            patch.object(engine, "_write_stderr"),
        ):
            output = engine._run_external(["skopeo", "inspect"], capture_stdout=True)

        self.assertEqual(output, "digest\n")
        self.assertEqual(run.call_count, 2)
        sleep.assert_called_once_with(engine.EXTERNAL_COMMAND_RETRY_DELAY_SECONDS)

    def test_external_command_fails_after_retry_budget_is_exhausted(self) -> None:
        with (
            patch.object(engine.subprocess, "run", return_value=self._result(1, stderr="registry unavailable")) as run,
            patch.object(engine.time, "sleep") as sleep,
            patch.object(engine, "_write_stderr"),
            self.assertRaisesRegex(engine.ContainerEngineError, "after 3 attempts"),
        ):
            engine._run_external(["skopeo", "copy"], capture_stdout=True)

        self.assertEqual(run.call_count, engine.EXTERNAL_COMMAND_ATTEMPTS)
        self.assertEqual(sleep.call_count, engine.EXTERNAL_COMMAND_ATTEMPTS - 1)

    def test_normal_command_is_not_retried(self) -> None:
        with (
            patch.object(engine.subprocess, "run", return_value=self._result(1)) as run,
            patch.object(engine.time, "sleep") as sleep,
            self.assertRaisesRegex(engine.ContainerEngineError, "exit code 1"),
        ):
            engine._run(["buildah", "bud"])

        run.assert_called_once()
        sleep.assert_not_called()

    def test_missing_registry_reference_is_not_retried(self) -> None:
        with (
            patch.object(
                engine.subprocess,
                "run",
                return_value=self._result(1, stderr="manifest unknown"),
            ) as run,
            patch.object(engine.time, "sleep") as sleep,
        ):
            digest = engine._remote_digest(["skopeo"], "ghcr.io/strukturpiloten/missing:tag")

        self.assertIsNone(digest)
        run.assert_called_once()
        sleep.assert_not_called()


class RetryWorkflowTests(unittest.TestCase):
    def test_workflow_reruns_only_failed_trusted_publication_jobs(self) -> None:
        workflow = Path(".github/workflows/retry-failed-publish-jobs.yml").read_text(encoding="utf-8")

        self.assertIn("workflow_run:", workflow)
        self.assertIn("github.event.workflow_run.run_attempt < 3", workflow)
        self.assertIn("github.event.workflow_run.event == 'schedule'", workflow)
        self.assertIn("sleep 120", workflow)
        self.assertIn("/rerun-failed-jobs", workflow)
        self.assertNotIn('/rerun"', workflow)


class PlanningTests(unittest.TestCase):
    def setUp(self) -> None:
        self.images = [
            {
                "name": "base",
                "metadataFile": "images/runtime/base/container.yaml",
                "build": {},
                "dependencies": {"internal": []},
                "inputs": ["images/base/**"],
            },
            {
                "name": "app",
                "metadataFile": "images/apps/app/container.yaml",
                "build": {},
                "dependencies": {"internal": [{"image": "base", "arg": "BASE_IMAGE"}]},
                "inputs": ["images/app/**"],
            },
        ]

    def test_topological_levels_and_reverse_dependencies(self) -> None:
        self.assertEqual(engine._topological_levels(self.images), [["base"], ["app"]])
        self.assertEqual(engine._expand_reverse_dependencies(self.images, {"base"}), {"base", "app"})

    def test_changed_image_selection(self) -> None:
        with patch.object(engine, "_changed_files", return_value=["images/app/Containerfile"]):
            self.assertEqual(engine._selected_image_names(self.images, _options()), {"app"})

    def test_global_automation_change_selects_every_image(self) -> None:
        with patch.object(engine, "_changed_files", return_value=["scripts/container_engine.py"]):
            self.assertEqual(engine._selected_image_names(self.images, _options()), {"base", "app"})

    def test_validation_only_change_selects_no_images(self) -> None:
        for changed_file in (".github/renovate.json", "container.schema.json", "pyproject.toml", "uv.lock"):
            with (
                self.subTest(changed_file=changed_file),
                patch.object(engine, "_changed_files", return_value=[changed_file]),
            ):
                self.assertEqual(engine._selected_image_names(self.images, _options()), set())

    def test_image_shared_directory_documentation_does_not_select_builds(self) -> None:
        self.images[0]["inputs"].append("images/podman/shared/**")
        self.images[0]["inputs"].append("shared/container-utilities/**")
        documentation_files = (
            "images/podman/shared/README.md",
            "images/podman/shared/docs/usage.md",
            "shared/container-utilities/README.md",
            "shared/container-utilities/docs/usage.md",
            "scripts/documentation.py",
            "scripts/docs_catalogue.py",
            "scripts/docs_observations.py",
            "scripts/docs_site.py",
        )
        for changed_file in documentation_files:
            with (
                self.subTest(changed_file=changed_file),
                patch.object(engine, "_changed_files", return_value=[changed_file]),
            ):
                self.assertEqual(engine._selected_image_names(self.images, _options()), set())

        with patch.object(engine, "_changed_files", return_value=["images/podman/shared/Containerfile"]):
            self.assertEqual(engine._selected_image_names(self.images, _options()), {"base"})
        with patch.object(engine, "_changed_files", return_value=["shared/container-utilities/check.sh"]):
            self.assertEqual(engine._selected_image_names(self.images, _options()), {"base"})

    def test_unavailable_diff_uses_safe_full_rebuild(self) -> None:
        with patch.object(engine, "_changed_files", return_value=None):
            self.assertEqual(engine._selected_image_names(self.images, _options()), {"base", "app"})

    def test_reliable_empty_diff_selects_nothing(self) -> None:
        with patch.object(engine, "_changed_files", return_value=[]):
            self.assertEqual(engine._selected_image_names(self.images, _options()), set())

    def test_manual_image_and_family_selection(self) -> None:
        image_options = engine.PlanOptions(
            event_name="workflow_dispatch",
            ref_name="main",
            default_branch="main",
            before=None,
            sha="c" * 40,
            max_stages=None,
            scope="image",
            target="app",
        )
        family_options = engine.PlanOptions(
            event_name="workflow_dispatch",
            ref_name="main",
            default_branch="main",
            before=None,
            sha="c" * 40,
            max_stages=None,
            scope="family",
            target="runtime",
        )
        self.assertEqual(engine._selected_image_names(self.images, image_options), {"app"})
        self.assertEqual(engine._selected_image_names(self.images, family_options), {"base"})

    def test_manual_all_includes_images_excluded_from_schedule(self) -> None:
        images = [*self.images, {"name": "manual-only", "build": {"scheduled": False}}]
        options = engine.PlanOptions(
            event_name="workflow_dispatch",
            ref_name="main",
            default_branch="main",
            before=None,
            sha="c" * 40,
            max_stages=None,
        )
        self.assertEqual(engine._selected_image_names(images, options), {"base", "app", "manual-only"})

    def test_invalid_manual_target_fails(self) -> None:
        options = engine.PlanOptions(
            event_name="workflow_dispatch",
            ref_name="main",
            default_branch="main",
            before=None,
            sha="c" * 40,
            max_stages=None,
            scope="family",
            target="missing",
        )
        with self.assertRaisesRegex(engine.ContainerEngineError, "does not exist"):
            engine._selected_image_names(self.images, options)

    def test_pull_request_diff_uses_base_and_head(self) -> None:
        with patch.object(engine, "_changed_files", return_value=["images/app/Containerfile"]) as changed_files:
            options = engine.PlanOptions(
                event_name="pull_request",
                ref_name="feature",
                default_branch="main",
                before="b" * 40,
                sha="c" * 40,
                max_stages=None,
            )
            self.assertEqual(engine._selected_image_names(self.images, options), {"app"})
        changed_files.assert_called_once_with(before="b" * 40, sha="c" * 40, event_name="pull_request")

    def test_build_plan_exposes_smoke_matrix_and_selection_reason(self) -> None:
        images = engine._load_images()
        with patch.object(
            engine,
            "_changed_files",
            return_value=["images/nextcloud/nextcloud-notifypush/Containerfile"],
        ):
            plan = engine._build_plan(images, _options())
        self.assertEqual([image["name"] for image in plan["images"]], ["nextcloud-notifypush"])
        self.assertEqual(
            {entry["arch"] for entry in plan["smokeBuildMatrix"]["include"]},
            {"amd64", "arm64"},
        )
        self.assertEqual(plan["selection"]["reason"], "image-specific or shared runtime input changed")
        for event_name in ("pull_request", "merge_group"):
            with self.subTest(event=event_name):
                plan["eventName"] = event_name
                self.assertIn("none (non-publishing)", engine._plan_summary(plan))

    def test_github_actions_hold_excludes_candidate_from_every_event_matrix(self) -> None:
        images = engine._load_images()
        held_names = {
            "strukturbo-nautobot",
            "strukturbo-hardware-builder",
            "strukturbo-hardware-discovery",
            "strukturbo-hardware-admin",
            "strukturbo-provisioning",
            "strukturbo-provisioning-lab-authority",
        }
        for event in ("schedule", "push", "pull_request", "merge_group", "workflow_dispatch"):
            options = engine.PlanOptions(event, "main", "main", "b" * 40, "c" * 40, None)
            with self.subTest(event=event), patch.object(engine, "_changed_files", return_value=None):
                plan = engine._build_plan(images, options)
                selected = {image["name"] for image in plan["images"]}
                self.assertTrue(held_names.isdisjoint(selected))
                self.assertIn("nextcloud-notifypush", selected)
                if event == "schedule":
                    self.assertTrue({"nvidia-networking", "strukturbo-firmware-fwupd"}.isdisjoint(selected))
                # Hardware candidates already opt out of nightly selection;
                # every other event selects them before applying the hold.
                expected_excluded = {"strukturbo-nautobot"} if event == "schedule" else held_names
                self.assertEqual(expected_excluded, set(plan["selection"]["githubActionsHeldImages"]))
                matrices = [plan["smokeBuildMatrix"]]
                for stage in plan["stageMatrices"]:
                    matrices.extend([stage["buildMatrix"], stage["publishMatrix"]])
                for matrix in matrices:
                    self.assertTrue(held_names.isdisjoint(entry["name"] for entry in matrix["include"]))
                self.assertIn("strukturbo-nautobot", engine._plan_summary(plan))

    def test_firmware_provider_targeted_staging_is_one_image_without_main_tags(self) -> None:
        images = engine._load_images()
        ref = "staging/firmware-providers-v0.1"
        for name in ("nvidia-networking", "strukturbo-firmware-fwupd"):
            options = engine.PlanOptions("workflow_dispatch", ref, "main", None, "c" * 40, None, "image", name)
            with self.subTest(image=name):
                plan = engine._build_plan(images, options)
                self.assertEqual([entry["name"] for entry in plan["images"]], [name])
                self.assertEqual(
                    [(entry["name"], entry["arch"]) for entry in plan["smokeBuildMatrix"]["include"]],
                    [(name, "amd64")],
                )
                self.assertEqual(plan["payloadMatrix"], {"include": []})
                self.assertEqual(plan["selection"]["githubActionsHeldImages"], [])
                self.assertEqual(
                    engine.promotion_tags(
                        event_name=options.event_name, ref_name=ref, default_branch="main", sha="c" * 40
                    ),
                    ["staging-firmware-providers-v0.1"],
                )

    def test_manual_exact_and_family_selection_do_not_override_hold(self) -> None:
        for scope, target in (("image", "strukturbo-nautobot"), ("family", "strukturbo")):
            options = engine.PlanOptions(
                "workflow_dispatch", "main", "main", None, "c" * 40, None, scope=scope, target=target
            )
            with self.subTest(scope=scope):
                plan = engine._build_plan(engine._load_images(), options)
                self.assertFalse(plan["hasImages"])
                self.assertEqual(plan["images"], [])
                self.assertEqual(plan["payloadMatrix"], {"include": []})
                self.assertEqual(plan["selection"]["githubActionsHeldImages"], ["strukturbo-nautobot"])
                self.assertIn("GitHub Actions hold", engine._plan_summary(plan))

    def test_direct_dependent_selection_cannot_bypass_parent_hold(self) -> None:
        self.images[0]["build"]["githubActions"] = False
        with patch.object(engine, "_changed_files", return_value=["images/app/Containerfile"]):
            plan = engine._build_plan(self.images, _options())
        self.assertFalse(plan["hasImages"])
        self.assertEqual(plan["selection"]["githubActionsHeldImages"], ["app"])
        self.assertEqual(plan["images"], [])
        self.assertEqual(plan["payloadMatrix"], {"include": []})

    def test_merge_group_diffs_queue_base_and_selects_all_queued_changes(self) -> None:
        options = engine.PlanOptions(
            event_name="merge_group",
            ref_name="gh-readonly-queue/main/pr-123-fixture",
            default_branch="main",
            before="b" * 40,
            sha="c" * 40,
            max_stages=None,
        )
        images = [*self.images, {"name": "unaffected", "inputs": ["images/unaffected/**"]}]
        with (
            patch.object(engine.shutil, "which", return_value="/usr/bin/git"),
            patch.object(
                engine.subprocess,
                "run",
                return_value=SimpleNamespace(
                    returncode=0, stdout="images/base/Containerfile\nimages/app/Containerfile\n"
                ),
            ) as diff,
        ):
            self.assertEqual(engine._selected_image_names(images, options), {"base", "app"})
        self.assertEqual(diff.call_args.args[0][-4:], ["diff", "--name-only", options.before, options.sha])

    def test_merge_group_without_base_falls_back_to_full_build(self) -> None:
        options = engine.PlanOptions(
            event_name="merge_group",
            ref_name="gh-readonly-queue/main/pr-123-fixture",
            default_branch="main",
            before=None,
            sha="c" * 40,
            max_stages=None,
        )
        self.assertEqual(engine._selected_image_names(self.images, options), {"base", "app"})


class InternalDependencyTests(unittest.TestCase):
    @staticmethod
    def _context(*, event_name: str = "push") -> engine._GitHubContext:
        return engine._GitHubContext(
            actor="actor",
            event_name=event_name,
            ref_name="main",
            repository="Strukturpiloten/containers",
            run_attempt="1",
            run_id="100",
            server_url="https://github.com",
            sha="c" * 40,
            token=None,
        )

    def test_selected_internal_dependency_uses_published_digest(self) -> None:
        context = self._context()
        dependency = {"name": "base", "image": "ghcr.io/strukturpiloten/base"}
        image = {
            "name": "app",
            "build": {
                "runtimeBaseArg": "BASE_IMAGE",
                "args": {"BASE_IMAGE": {"type": "internal-image", "value": f"ghcr.io/strukturpiloten/base@{DIGEST}"}},
            },
            "dependencies": {"internal": [{"image": "base", "arg": "BASE_IMAGE"}]},
        }
        plan = {"images": [dependency, image]}

        with tempfile.TemporaryDirectory() as temporary_directory:
            result_path = Path(temporary_directory) / "base-build-result.json"
            result_path.write_text(
                json.dumps(
                    {
                        "imageName": "base",
                        "image": "ghcr.io/strukturpiloten/base",
                        "sourceRevision": context.sha,
                        "indexDigest": DIGEST,
                    }
                ),
                encoding="utf-8",
            )
            build_args, base_name, base_digest = engine._build_base_args(
                plan,
                image,
                context,
                Path(temporary_directory),
            )

        self.assertIn(f"BASE_IMAGE=ghcr.io/strukturpiloten/base@{DIGEST}", build_args)
        self.assertEqual(base_name, "ghcr.io/strukturpiloten/base")
        self.assertEqual(base_digest, DIGEST)

    def test_dependency_result_revision_must_match(self) -> None:
        dependency = {"name": "base", "image": "ghcr.io/strukturpiloten/base"}
        with tempfile.TemporaryDirectory() as temporary_directory:
            result_path = Path(temporary_directory) / "base-build-result.json"
            result_path.write_text(
                json.dumps(
                    {
                        "imageName": "base",
                        "image": "ghcr.io/strukturpiloten/base",
                        "sourceRevision": "wrong",
                        "indexDigest": DIGEST,
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(engine.ContainerEngineError, "different source revision"):
                engine._dependency_result_reference(
                    dependency_name="base",
                    dependency_image=dependency,
                    dependency_results_dir=Path(temporary_directory),
                    source_revision="expected",
                )

    def test_pr_smoke_build_uses_pinned_internal_fallback(self) -> None:
        context = self._context(event_name="pull_request")
        dependency = {"name": "base", "image": "ghcr.io/strukturpiloten/base"}
        image = {
            "name": "app",
            "build": {
                "runtimeBaseArg": "BASE_IMAGE",
                "args": {"BASE_IMAGE": {"type": "internal-image", "value": f"ghcr.io/strukturpiloten/base@{DIGEST}"}},
            },
            "dependencies": {"internal": [{"image": "base", "arg": "BASE_IMAGE"}]},
        }
        build_args, base_name, base_digest = engine._build_base_args(
            {"sourceRevision": context.sha, "images": [dependency, image]},
            image,
            context,
            None,
            use_published_dependency_fallback=True,
        )
        self.assertIn(f"BASE_IMAGE=ghcr.io/strukturpiloten/base@{DIGEST}", build_args)
        self.assertEqual(base_name, "ghcr.io/strukturpiloten/base")
        self.assertEqual(base_digest, DIGEST)

    def test_runtime_base_comes_from_explicit_runtime_argument(self) -> None:
        image = {
            "name": "app",
            "build": {
                "runtimeBaseArg": "RUNTIME_IMAGE",
                "args": {
                    "BASE_IMAGE": {
                        "type": "external-image",
                        "value": f"registry.example.com/builder:1.0.0@sha256:{'b' * 64}",
                    },
                    "RUNTIME_IMAGE": {
                        "type": "external-image",
                        "value": f"registry.example.com/runtime:1.0.0@{DIGEST}",
                    },
                },
            },
        }
        _build_args, base_name, base_digest = engine._build_base_args(
            {"images": [image]},
            image,
            self._context(),
            None,
        )
        self.assertEqual(base_name, "registry.example.com/runtime:1.0.0")
        self.assertEqual(base_digest, DIGEST)


class ReleaseValidationTests(unittest.TestCase):
    def test_release_metadata_is_derived_from_selected_image(self) -> None:
        image, version, release_tags = engine._release_metadata("nextcloud-phpfpm")
        self.assertEqual(image["name"], "nextcloud-phpfpm")
        self.assertEqual(version, "1.0.0")
        self.assertEqual(release_tags, ["v1.0.0", "v1.0", "v1"])
        with self.assertRaisesRegex(engine.ContainerEngineError, "not found in repository metadata"):
            engine._release_metadata("missing")

    def test_publish_workflow_finalizes_releases_automatically(self) -> None:
        workflow = engine._publish_workflow(1)
        self.assertIn("uses: ./.github/workflows/publish-one-image.yml", workflow)
        reusable = (engine._repo_root() / ".github/workflows/publish-one-image.yml").read_text()
        self.assertIn("uses: ./.github/actions/finalize-release", reusable)
        self.assertIn("needs: publish", reusable)
        self.assertIn("contents: write", workflow)
        self.assertNotIn("source-sha", workflow)

    def test_release_candidate_must_match_revision_and_version(self) -> None:
        inspection = {
            "Digest": DIGEST,
            "Labels": {
                "org.opencontainers.image.revision": "c" * 40,
                "org.opencontainers.image.version": "1.2.3",
            },
        }
        self.assertEqual(
            engine._validate_release_inspection(
                inspection,
                source_reference="example:sha-source",
                source_revision="c" * 40,
                version="1.2.3",
            ),
            DIGEST,
        )

        with self.assertRaisesRegex(engine.ContainerEngineError, "does not carry OCI version"):
            engine._validate_release_inspection(
                inspection,
                source_reference="example:sha-source",
                source_revision="c" * 40,
                version="2.0.0",
            )

    def test_source_timestamp_is_derived_from_git_commit(self) -> None:
        with (
            patch.object(engine, "_tool", return_value="git"),
            patch.object(engine, "_run", return_value="1700000000\n"),
        ):
            timestamp, created = engine._source_timestamp("c" * 40)
        self.assertEqual(timestamp, 1700000000)
        self.assertEqual(created, "2023-11-14T22:13:20Z")


class VersionProgressionTests(unittest.TestCase):
    def test_forward_version_change_is_valid(self) -> None:
        current = [{"name": "example", "version": "v2.0.0"}]
        previous = {"example": {"name": "example", "version": "v1.9.9"}}
        with (
            patch.object(engine, "_load_images", return_value=current),
            patch.object(engine, "_validate_images"),
            patch.object(engine, "_images_at_revision", return_value=previous),
            patch.object(engine, "_write_stdout") as stdout,
        ):
            engine._command_validate_versions(SimpleNamespace(before="b" * 40))
        stdout.assert_called_once_with("Validated version progression: example: 1.9.9 -> 2.0.0.")

    def test_version_downgrade_is_rejected(self) -> None:
        current = [{"name": "example", "version": "v1.0.0"}]
        previous = {"example": {"name": "example", "version": "v2.0.0"}}
        with (
            patch.object(engine, "_load_images", return_value=current),
            patch.object(engine, "_validate_images"),
            patch.object(engine, "_images_at_revision", return_value=previous),
            self.assertRaisesRegex(engine.ContainerEngineError, "version must move forward"),
        ):
            engine._command_validate_versions(SimpleNamespace(before="b" * 40))


class PromotionTests(unittest.TestCase):
    def test_existing_sha_tag_cannot_be_overwritten(self) -> None:
        context = engine._GitHubContext(
            actor="actor",
            event_name="push",
            ref_name="main",
            repository="Strukturpiloten/containers",
            run_attempt="1",
            run_id="100",
            server_url="https://github.com",
            sha="c" * 40,
            token=None,
        )
        args = SimpleNamespace(
            image="ghcr.io/strukturpiloten/example",
            digest=DIGEST,
            default_branch="main",
            build_result=None,
        )
        with (
            patch.object(engine, "_github_context", return_value=context),
            patch.object(engine, "_tool", side_effect=lambda name: name),
            patch.object(engine, "_validate_publication_source", return_value=engine.PublicationIdentity(100, 1)),
            patch.object(engine, "_remote_digest", return_value=f"sha256:{'b' * 64}"),
            patch.object(engine, "_run") as run,
            self.assertRaisesRegex(engine.ContainerEngineError, "Refusing to overwrite immutable registry tag"),
        ):
            engine._command_promote_image(args)
        run.assert_not_called()

    def test_scheduled_rebuild_promotes_branch_and_latest_before_finalization(self) -> None:
        context = engine._GitHubContext(
            actor="actor",
            event_name="schedule",
            ref_name="main",
            repository="Strukturpiloten/containers",
            run_attempt="1",
            run_id="100",
            server_url="https://github.com",
            sha="c" * 40,
            token="token",  # noqa: S106
        )
        args = SimpleNamespace(
            image="ghcr.io/strukturpiloten/example",
            digest=DIGEST,
            default_branch="main",
            build_result=None,
        )
        with (
            patch.object(engine, "_github_context", return_value=context),
            patch.object(engine, "_tool", side_effect=lambda name: name),
            patch.object(engine, "_validate_publication_source", return_value=engine.PublicationIdentity(100, 1)),
            patch.object(engine, "_remote_digest", side_effect=[None, None, DIGEST, DIGEST]),
            patch.object(engine, "_write_github_outputs") as outputs,
            patch.object(engine, "_run") as run,
        ):
            engine._command_promote_image(args)

        promoted_targets = [call.args[0][-1] for call in run.call_args_list]
        self.assertEqual(
            promoted_targets,
            [
                "docker://ghcr.io/strukturpiloten/example:main",
                "docker://ghcr.io/strukturpiloten/example:latest",
            ],
        )
        outputs.assert_called_once_with({"promoted_tags": "main,latest"})

    def test_scheduled_rebuild_records_promoted_tags_in_build_result(self) -> None:
        context = engine._GitHubContext(
            actor="actor",
            event_name="schedule",
            ref_name="main",
            repository="Strukturpiloten/containers",
            run_attempt="1",
            run_id="100",
            server_url="https://github.com",
            sha="c" * 40,
            token="token",  # noqa: S106
        )
        with tempfile.TemporaryDirectory() as temporary_directory:
            build_result_path = Path(temporary_directory) / "example-build-result.json"
            build_result_path.write_text(
                json.dumps(
                    {
                        "image": "ghcr.io/strukturpiloten/example",
                        "indexDigest": DIGEST,
                        "sourceRevision": "c" * 40,
                        "runId": "100",
                        "runAttempt": "1",
                        "tags": ["run-100-1"],
                    }
                ),
                encoding="utf-8",
            )
            args = SimpleNamespace(
                image="ghcr.io/strukturpiloten/example",
                digest=DIGEST,
                default_branch="main",
                build_result=str(build_result_path),
            )
            with (
                patch.object(engine, "_github_context", return_value=context),
                patch.object(engine, "_tool", side_effect=lambda name: name),
                patch.object(engine, "_validate_publication_source", return_value=engine.PublicationIdentity(100, 1)),
                patch.object(engine, "_remote_digest", side_effect=[None, None, DIGEST, DIGEST]),
                patch.object(engine, "_write_github_outputs"),
                patch.object(engine, "_run"),
            ):
                engine._command_promote_image(args)

            result = json.loads(build_result_path.read_text(encoding="utf-8"))

        self.assertEqual(result["tags"], ["run-100-1", "main", "latest"])


class AutomaticReleaseTests(unittest.TestCase):
    @staticmethod
    def _context() -> engine._GitHubContext:
        return engine._GitHubContext(
            actor="actor",
            event_name="push",
            ref_name="main",
            repository="Strukturpiloten/containers",
            run_attempt="1",
            run_id="100",
            server_url="https://github.com",
            sha="c" * 40,
            token="token",  # noqa: S106
        )

    @staticmethod
    def _run(command: list[str], **_kwargs: object) -> str:
        if "--config" in command:
            return json.dumps(
                {
                    "config": {
                        "Labels": {
                            "org.opencontainers.image.revision": "c" * 40,
                            "org.opencontainers.image.version": "1.0.0",
                        }
                    }
                }
            )
        return ""

    @staticmethod
    def _build_result(path: Path) -> None:
        path.write_text(
            json.dumps(
                {
                    "imageName": "nextcloud-phpfpm",
                    "image": "ghcr.io/strukturpiloten/nextcloud-phpfpm",
                    "version": "1.0.0",
                    "sourceRevision": "c" * 40,
                    "indexDigest": DIGEST,
                    "tags": ["run-100-1-sha-source", "main", "latest"],
                    "runId": "100",
                    "runAttempt": "1",
                }
            ),
            encoding="utf-8",
        )

    def test_github_release_payload_is_automatic_and_image_scoped(self) -> None:
        response = MagicMock()
        response.status = 201
        response.read.return_value = b'{"id": 1}'
        response.__enter__.return_value = response
        with patch.object(engine.urllib.request, "urlopen", return_value=response) as urlopen:
            release = engine._create_github_release(
                self._context(),
                image_name="nextcloud-phpfpm",
                version="1.0.0",
                source_revision="c" * 40,
            )

        request = urlopen.call_args.args[0]
        payload = json.loads(request.data)
        self.assertEqual(release, {"id": 1})
        self.assertEqual(payload["tag_name"], "nextcloud-phpfpm/v1.0.0")
        self.assertEqual(payload["target_commitish"], "c" * 40)
        self.assertFalse(payload["prerelease"])
        self.assertEqual(payload["make_latest"], "false")

    def test_missing_release_is_created_and_semver_tags_are_promoted(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            result_path = Path(temporary_directory) / "nextcloud-phpfpm-build-result.json"
            self._build_result(result_path)
            args = SimpleNamespace(image="nextcloud-phpfpm", build_result=str(result_path), default_branch="main")
            with (
                patch.object(engine, "_github_context", return_value=self._context()),
                patch.object(engine, "_github_release", return_value=None),
                patch.object(engine, "_create_github_release", return_value={"id": 1}) as create_release,
                patch.object(engine, "_git_tag_revision", return_value=None),
                patch.object(engine, "_tool", side_effect=lambda name: name),
                patch.object(engine, "_validate_publication_source", return_value=engine.PublicationIdentity(100, 1)),
                patch.object(engine, "_remote_digest", return_value=None),
                patch.object(engine, "_run", side_effect=self._run) as run,
                patch.object(engine, "_write_github_outputs") as outputs,
            ):
                engine._command_finalize_release(args)

            result = json.loads(result_path.read_text(encoding="utf-8"))

        create_release.assert_called_once_with(
            self._context(),
            image_name="nextcloud-phpfpm",
            version="1.0.0",
            source_revision="c" * 40,
        )
        copy_targets = [call.args[0][-1] for call in run.call_args_list if "copy" in call.args[0]]
        self.assertEqual(
            copy_targets,
            [
                "docker://ghcr.io/strukturpiloten/nextcloud-phpfpm:v1.0.0",
                "docker://ghcr.io/strukturpiloten/nextcloud-phpfpm:v1.0",
                "docker://ghcr.io/strukturpiloten/nextcloud-phpfpm:v1",
            ],
        )
        self.assertEqual(result["releaseTag"], "nextcloud-phpfpm/v1.0.0")
        self.assertEqual(result["tags"][-3:], ["v1.0.0", "v1.0", "v1"])
        outputs.assert_called_once_with(
            {
                "image_name": "nextcloud-phpfpm",
                "image": "ghcr.io/strukturpiloten/nextcloud-phpfpm",
                "version": "1.0.0",
                "index_digest": DIGEST,
                "tags": "v1.0.0,v1.0,v1",
                "release_tag": "nextcloud-phpfpm/v1.0.0",
            }
        )

    def test_existing_release_allows_maintenance_update(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            result_path = Path(temporary_directory) / "nextcloud-phpfpm-build-result.json"
            self._build_result(result_path)
            original = json.loads(result_path.read_text(encoding="utf-8"))
            original["publishedAt"] = "2026-09-27T12:34:56+00:00"
            result_path.write_text(json.dumps(original), encoding="utf-8")
            args = SimpleNamespace(image="nextcloud-phpfpm", build_result=str(result_path), default_branch="main")
            with (
                patch.object(engine, "_github_context", return_value=self._context()),
                patch.object(engine, "_github_release", return_value={"id": 1}),
                patch.object(engine, "_create_github_release") as create_release,
                patch.object(engine, "_tool", side_effect=lambda name: name),
                patch.object(engine, "_validate_publication_source", return_value=engine.PublicationIdentity(100, 1)),
                patch.object(
                    engine,
                    "_preflight_promotion",
                    return_value={
                        "v1.0.0": f"sha256:{'b' * 64}",
                        "v1.0": f"sha256:{'b' * 64}",
                        "v1": f"sha256:{'b' * 64}",
                    },
                ),
                patch.object(engine, "_remote_digest", return_value=f"sha256:{'b' * 64}"),
                patch.object(engine, "_run", side_effect=self._run) as run,
                patch.object(engine, "_write_github_outputs"),
            ):
                engine._command_finalize_release(args)
            finalized = json.loads(result_path.read_text(encoding="utf-8"))

        create_release.assert_not_called()
        self.assertEqual(len([call for call in run.call_args_list if "copy" in call.args[0]]), 3)
        self.assertEqual(finalized["publishedAt"], original["publishedAt"])

    def test_unowned_exact_tag_collision_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            result_path = Path(temporary_directory) / "nextcloud-phpfpm-build-result.json"
            self._build_result(result_path)
            args = SimpleNamespace(image="nextcloud-phpfpm", build_result=str(result_path), default_branch="main")
            with (
                patch.object(engine, "_github_context", return_value=self._context()),
                patch.object(engine, "_github_release", return_value=None),
                patch.object(engine, "_create_github_release") as create_release,
                patch.object(engine, "_git_tag_revision", return_value=None),
                patch.object(engine, "_tool", side_effect=lambda name: name),
                patch.object(engine, "_validate_publication_source", return_value=engine.PublicationIdentity(100, 1)),
                patch.object(
                    engine,
                    "_preflight_promotion",
                    return_value={
                        "v1.0.0": f"sha256:{'b' * 64}",
                        "v1.0": f"sha256:{'b' * 64}",
                        "v1": f"sha256:{'b' * 64}",
                    },
                ),
                patch.object(engine, "_remote_digest", return_value=f"sha256:{'b' * 64}"),
                patch.object(engine, "_run", side_effect=self._run),
                self.assertRaisesRegex(engine.ContainerEngineError, "Refusing to claim existing registry tag"),
            ):
                engine._command_finalize_release(args)

        create_release.assert_not_called()


class RepositoryValidationTests(unittest.TestCase):
    def test_repository_metadata_validates(self) -> None:
        images = engine._load_images()
        engine._validate_images(images)
        self.assertGreaterEqual(len(images), 3)


if __name__ == "__main__":
    unittest.main()
