"""Exercise the saved publication report and conservative evidence joins."""

from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import container_engine as engine
from scripts import publication_report

_FIXTURE = Path(__file__).with_name("fixtures") / "publication-report.json"


def _fixture() -> publication_report.Record:
    return json.loads(_FIXTURE.read_text(encoding="utf-8"))


class HistoricalReportTests(unittest.TestCase):
    def setUp(self) -> None:
        report = publication_report.report(_fixture())
        self.attempts = {attempt["runId"]: attempt for attempt in report["attempts"]}
        self.rows = {run: [row for row in report["rows"] if row["runId"] == run] for run in self.attempts}

    def test_historical_selected_parent_sets_are_explicit(self) -> None:
        snapshot = _fixture()
        plans = {entry["runId"]: entry["images"] for entry in snapshot["planEvidence"]}
        self.assertEqual(len(plans), 6)
        self.assertEqual(len(snapshot["completionEvidence"]), 29)
        self.assertEqual(sum(len(rows) for rows in self.rows.values()), 41)
        for attempt in snapshot["attempts"]:
            for image in attempt["selected"]:
                self.assertEqual(plans[attempt["runId"]][image["imageName"]]["dependsOn"], [])
                self.assertEqual(image["dependsOn"], [])
            for observation in attempt["observations"]:
                self.assertEqual(observation["dependencies"], {})

    def test_exact_cancellations_and_disjoint_success(self) -> None:
        missed = set()
        for run, push, event, count in (
            ("52101451322", "56941403222", "31583369125", 4),
            ("52107638518", "56948015957", "31482945899", 2),
        ):
            attempt = self.attempts[run]
            self.assertEqual((attempt["pushId"], attempt["pushEventId"]), (push, event))
            self.assertEqual(
                (attempt["conclusion"], attempt["jobsCount"], attempt["artifactsCount"]), ("cancelled", 0, 0)
            )
            self.assertEqual(len(self.rows[run]), count)
            for row in self.rows[run]:
                self.assertEqual(row["status"], "open/uncertain")
                self.assertIsNone(row["finalizer"])
                self.assertIsNone(row["indexDigest"])
                missed.add(row["imageName"])
        success = self.rows["52108241701"]
        self.assertIsNone(self.attempts["52108241701"]["pushId"])
        self.assertEqual(len(success), 4)
        self.assertTrue(missed.isdisjoint(row["imageName"] for row in success))
        self.assertTrue(all(row["status"] == "exact-completion" for row in success))

    def test_first_later_matching_input_and_superseding_schedule(self) -> None:
        earlier = self.rows["52096707693"]
        later = self.rows["52132064361"]
        schedule = self.rows["52295370990"]
        earliest = {row["imageName"]: row for row in later if row["status"] == "later-matching-input"}
        self.assertEqual(len(earliest), 6)
        self.assertIsNone(self.attempts["52132064361"]["pushId"])
        self.assertEqual(self.attempts["52132064361"]["conclusion"], "failure")
        self.assertEqual(
            set(earliest), {row["imageName"] for row in earlier if row["status"] == "earlier-different-input"}
        )
        for row in earliest.values():
            self.assertTrue(row["exactCompletion"])
            self.assertEqual(row["inputs"], row["comparison"]["inputs"])
            self.assertNotEqual(row["sourceRevision"], row["comparison"]["sourceRevision"])
            self.assertNotEqual(row["publishedAt"], row["finalizer"]["completedAt"])
        self.assertEqual(earliest["docker-fedora-44-rootful"]["elapsedToFinalizerSeconds"], 19140)
        self.assertEqual(earliest["typo3-phpfpm"]["elapsedToFinalizerSeconds"], 21777)
        self.assertEqual(sum(row["status"] == "superseded-input" for row in schedule), 4)
        self.assertEqual(sum(row.get("matchedAliasReadbacks", 0) for row in schedule), 60)

    def _assert_unproven_comparison(self, row: publication_report.Record, attempt: str | None) -> None:
        self.assertTrue(row["exactCompletion"])
        self.assertEqual(row["status"], "exact-completion")
        self.assertIsNotNone(row["indexDigest"])
        self.assertEqual(row["comparison"]["attempt"], attempt)
        self.assertEqual(row["comparison"].get("status"), "open/uncertain")
        self.assertIsNone(row["comparison"]["plan"])
        self.assertNotIn("inputs", row["comparison"])
        self.assertNotIn("failedAt", row["comparison"])
        self.assertNotIn("failedJob", row["comparison"])
        self.assertNotIn("elapsedFrom", row)
        self.assertNotIn("sameSubjectRecoverySeconds", row)
        self.assertIsNone(row["elapsedToFinalizerSeconds"])

    def test_absent_baseline_plan_preserves_independent_991_completion(self) -> None:
        snapshot = _fixture()
        (baseline,) = (attempt for attempt in snapshot["attempts"] if attempt["runId"] == "52101451322")
        del baseline["plan"]
        (row,) = (
            row
            for row in publication_report.report(snapshot)["rows"]
            if row["runId"] == "52132064361" and row["imageName"] == "docker-fedora-44-rootful"
        )
        self._assert_unproven_comparison(row, "52101451322/1")

    def test_invalid_baseline_plan_blocks_each_historical_comparison(self) -> None:
        snapshot = _fixture()
        for baseline_id, image_name, targets in (
            ("52101451322", "docker-fedora-44-rootful", {"52096707693", "52132064361", "52295370990"}),
            ("52096707693", "docker-24-rootful", {"52132064361"}),
        ):
            (baseline,) = (attempt for attempt in snapshot["attempts"] if attempt["runId"] == baseline_id)
            for invalid in (None, "", " \t", 42):
                with self.subTest(baseline=baseline_id, plan=invalid), patch.dict(baseline, {"plan": invalid}):
                    rows = {
                        row["runId"]: row
                        for row in publication_report.report(snapshot)["rows"]
                        if row["runId"] in targets and row["imageName"] == image_name
                    }
                    self.assertEqual(set(rows), targets)
                    for row in rows.values():
                        self._assert_unproven_comparison(row, f"{baseline_id}/1")

    def test_crossed_comparison_reference_stays_unproven(self) -> None:
        snapshot = _fixture()
        (later,) = (attempt for attempt in snapshot["attempts"] if attempt["runId"] == "52132064361")
        (image,) = (image for image in later["selected"] if image["imageName"] == "docker-fedora-44-rootful")
        for crossed in ({"plan": later["plan"]}, {"attempt": "52108241701/1"}):
            with self.subTest(crossed=crossed), patch.dict(image["comparison"], crossed):
                (row,) = (
                    row
                    for row in publication_report.report(snapshot)["rows"]
                    if row["runId"] == later["runId"] and row["imageName"] == image["imageName"]
                )
                self._assert_unproven_comparison(row, image["comparison"]["attempt"])

    def test_substituting_disjoint_993_plan_does_not_credit_cancelled_989(self) -> None:
        snapshot = _fixture()
        runs = {run["runId"]: run for run in snapshot["attempts"]}
        runs["52101451322"]["plan"] = runs["52108241701"]["plan"]
        (baseline,) = (proof for proof in snapshot["planEvidence"] if proof["runId"] == "52101451322")
        for reference in (baseline["plan"], runs["52108241701"]["plan"]):
            with self.subTest(reference=reference), patch.dict(baseline, {"plan": reference}):
                rows = publication_report.report(snapshot)["rows"]
                (row,) = (
                    row
                    for row in rows
                    if row["runId"] == "52132064361" and row["imageName"] == "docker-fedora-44-rootful"
                )
                self._assert_unproven_comparison(row, "52101451322/1")
                exact_993 = [row for row in rows if row["runId"] == "52108241701"]
                self.assertEqual(len(exact_993), 4)
                self.assertTrue(all(row["exactCompletion"] for row in exact_993))

    def test_valid_baseline_cannot_substitute_for_the_later_receipts_plan(self) -> None:
        snapshot = _fixture()
        runs = {run["runId"]: run for run in snapshot["attempts"]}
        later = runs["52132064361"]
        later["plan"] = runs["52101451322"]["plan"]
        (observation,) = (item for item in later["observations"] if item["imageName"] == "docker-fedora-44-rootful")
        observation["plan"] = later["plan"]
        (row,) = (
            row
            for row in publication_report.report(snapshot)["rows"]
            if row["runId"] == later["runId"] and row["imageName"] == observation["imageName"]
        )
        self.assertFalse(row["exactCompletion"])
        self.assertEqual(row["status"], "open/uncertain")
        self.assertEqual(row["comparison"]["status"], "open/uncertain")
        self.assertIsNone(row["elapsedToFinalizerSeconds"])

    def test_comparison_rejects_missing_or_crossed_baseline_binding(self) -> None:
        snapshot = _fixture()
        evidence = {entry["runId"]: entry for entry in snapshot["planEvidence"]}
        baseline = evidence["52101451322"]
        target = "docker-fedora-44-rootful"
        for field in ("runId", "runAttempt", "sourceRevision", "plan", "sourceTree", "pushEventId"):
            crossed = evidence["52108241701"].get(field)
            if field == "runAttempt":
                crossed = "2"
            for value in (None,) if field == "sourceTree" else (None, crossed):
                with self.subTest(field=field, value=value), patch.dict(baseline, {field: value}):
                    (row,) = (
                        row
                        for row in publication_report.report(snapshot)["rows"]
                        if row["runId"] == "52132064361" and row["imageName"] == target
                    )
                    self._assert_unproven_comparison(row, "52101451322/1")
        for images in ({}, evidence["52108241701"]["images"]):
            with self.subTest(images=images), patch.dict(baseline, {"images": images}):
                (row,) = (
                    row
                    for row in publication_report.report(snapshot)["rows"]
                    if row["runId"] == "52132064361" and row["imageName"] == target
                )
                self._assert_unproven_comparison(row, "52101451322/1")

    def test_crossed_failed_job_does_not_replace_bound_mixed_failure(self) -> None:
        snapshot = _fixture()
        runs = {run["runId"]: run for run in snapshot["attempts"]}
        later = runs["52132064361"]
        (image,) = (image for image in later["selected"] if image["imageName"] == "docker-24-rootful")
        image["comparison"]["failedJob"] = runs["52108241701"]["plan"]
        (row,) = (
            row
            for row in publication_report.report(snapshot)["rows"]
            if row["runId"] == later["runId"] and row["imageName"] == image["imageName"]
        )
        self._assert_unproven_comparison(row, "52096707693/1")

    def test_selected_timing_claims_never_supply_comparison_timing(self) -> None:
        snapshot = _fixture()
        runs = {run["runId"]: run for run in snapshot["attempts"]}
        later = runs["52132064361"]
        (image,) = (image for image in later["selected"] if image["imageName"] == "docker-24-rootful")
        comparison = image["comparison"]

        def reported_image() -> publication_report.Record:
            return next(
                row
                for row in publication_report.report(snapshot)["rows"]
                if row["runId"] == later["runId"] and row["imageName"] == image["imageName"]
            )

        valid = reported_image()
        supplied = {
            "elapsedFrom": "2026-12-27T10:00:00Z",
            "elapsedToFinalizerSeconds": 1,
            "sameSubjectRecoverySeconds": 2,
            "elapsedSeconds": 3,
            "failedAt": "2026-12-27T11:00:00Z",
            "failedJob": runs["52108241701"]["plan"],
            "publishedAt": "2026-12-27T12:00:00Z",
            "completedAt": "2026-12-27T12:00:00Z",
        }
        with (
            patch.dict(image, supplied),
            patch.dict(
                comparison,
                {
                    key: supplied[key]
                    for key in (
                        "elapsedFrom",
                        "elapsedToFinalizerSeconds",
                        "sameSubjectRecoverySeconds",
                        "elapsedSeconds",
                        "completedAt",
                    )
                },
            ),
        ):
            self.assertEqual(reported_image(), valid)
            for identity, timing in (
                ({"failedJob": runs["52108241701"]["plan"]}, {"elapsedFrom": supplied["elapsedFrom"]}),
                ({"sourceRevision": later["sourceRevision"]}, {"failedAt": supplied["failedAt"]}),
            ):
                with self.subTest(identity=identity, timing=timing), patch.dict(comparison, {**identity, **timing}):
                    row = reported_image()
                    self._assert_unproven_comparison(row, "52096707693/1")
                    self.assertEqual(row["publishedAt"], valid["publishedAt"])
                    self.assertTrue({"elapsedSeconds", "failedAt", "failedJob", "completedAt"}.isdisjoint(row))
                    self.assertTrue(supplied.keys().isdisjoint(row["comparison"]))
            with patch.dict(comparison):
                del comparison["attempt"]
                del comparison["failedAt"]
                row = reported_image()
                self._assert_unproven_comparison(row, None)
                self.assertTrue(supplied.keys().isdisjoint(row["comparison"]))
            with patch.dict(later, {"plan": None}):
                row = reported_image()
                self.assertFalse(row["exactCompletion"])
                self.assertIsNone(row["publishedAt"])
                self.assertIsNone(row["elapsedToFinalizerSeconds"])
                self.assertTrue((supplied.keys() - {"publishedAt", "elapsedToFinalizerSeconds"}).isdisjoint(row))

    def test_empty_comparison_cannot_inherit_supplied_timing(self) -> None:
        snapshot = _fixture()
        (later,) = (run for run in snapshot["attempts"] if run["runId"] == "52132064361")
        (image,) = (image for image in later["selected"] if image["imageName"] == "docker-24-rootful")
        for comparison in ({}, None):
            with (
                self.subTest(comparison=comparison),
                patch.dict(
                    image,
                    {
                        "comparison": comparison,
                        "elapsedFrom": "2026-12-27T10:00:00Z",
                        "sameSubjectRecoverySeconds": 1,
                    },
                ),
            ):
                (row,) = (
                    row
                    for row in publication_report.report(snapshot)["rows"]
                    if row["runId"] == later["runId"] and row["imageName"] == image["imageName"]
                )
                self._assert_unproven_comparison(row, None)

    def test_supplied_comparison_values_and_mixed_failure_are_bound(self) -> None:
        snapshot = _fixture()
        runs = {run["runId"]: run for run in snapshot["attempts"]}
        later = runs["52132064361"]
        earlier = runs["52096707693"]
        (image,) = (image for image in later["selected"] if image["imageName"] == "docker-24-rootful")
        comparison = image["comparison"]

        def comparison_row() -> publication_report.Record:
            return next(
                row
                for row in publication_report.report(snapshot)["rows"]
                if row["runId"] == later["runId"] and row["imageName"] == image["imageName"]
            )

        (proof,) = (evidence for evidence in snapshot["planEvidence"] if evidence["runId"] == earlier["runId"])
        failure = proof["images"][image["imageName"]]
        self.assertTrue(failure["failedJob"].endswith("/52096707693/job/161095012948"))
        self.assertEqual(failure["failedAt"], "2026-12-27T11:04:38Z")
        self.assertNotIn("failedJob", comparison)
        self.assertEqual(comparison_row()["elapsedToFinalizerSeconds"], 18194)
        claims = {key: earlier[key] for key in ("runId", "runAttempt", "sourceRevision", "plan", "evidence")}
        claims["imageName"] = image["imageName"]
        claims["failedJob"] = failure["failedJob"]
        with patch.dict(comparison, claims):
            self.assertEqual(comparison_row()["elapsedToFinalizerSeconds"], 18194)
            self.assertEqual(comparison_row()["comparison"]["failedJob"], failure["failedJob"])
        for field, value in (
            ("attempt", "52108241701/1"),
            ("runId", later["runId"]),
            ("runAttempt", "2"),
            ("sourceRevision", later["sourceRevision"]),
            ("imageName", "podman-ubuntu-26.04-rootful"),
            ("kind", "tracked-input"),
            ("plan", later["plan"]),
            ("evidence", later["evidence"]),
            ("failedJob", proof["images"]["podman-ubuntu-26.04-rootful"]["failedJob"]),
            ("failedJob", None),
            ("failedAt", "2026-12-27T13:28:22Z"),
            ("failedAt", None),
        ):
            with self.subTest(field=field, value=value), patch.dict(comparison, {field: value}):
                self._assert_unproven_comparison(comparison_row(), comparison["attempt"])
        with patch.dict(comparison):
            del comparison["failedAt"]
            self._assert_unproven_comparison(comparison_row(), "52096707693/1")
        for field in ("failedJob", "failedAt"):
            with self.subTest(missing=field), patch.dict(failure):
                del failure[field]
                self._assert_unproven_comparison(comparison_row(), "52096707693/1")
        with patch.dict(failure, {"failedJob": later["plan"]}):
            self._assert_unproven_comparison(comparison_row(), "52096707693/1")

        injected = {
            "status": "later-matching-input",
            "reason": "caller assertion",
            "elapsedFrom": earlier["createdAt"],
            "elapsedToFinalizerSeconds": 1,
            "sameSubjectRecoverySeconds": 1,
        }
        with patch.dict(comparison, injected):
            row = comparison_row()
            self.assertEqual(row["elapsedToFinalizerSeconds"], 18194)
            self.assertIsNone(row["sameSubjectRecoverySeconds"])
            self.assertTrue(injected.keys().isdisjoint(row["comparison"]))

    def test_mixed_failure_and_different_later_subjects(self) -> None:
        mixed = self.attempts["52096707693"]
        self.assertEqual(mixed["jobConclusions"], {"success": 394, "failure": 3, "skipped": 4})
        helper = mixed["retryHelper"]
        self.assertEqual((helper["waits"], helper["reruns"], helper["latestAttempt"]), (0, 0, "1"))
        open_rows = {row["imageName"]: row for row in self.rows["52096707693"] if not row["exactCompletion"]}
        amd_arm = open_rows["docker-24-rootful"]["partial"]
        self.assertEqual((amd_arm["successfulArchitecture"], amd_arm["failedArchitecture"]), ("amd64", "arm64"))
        self.assertIsNone(amd_arm["arm64RuntimeOrScanReceipt"])
        rootful = open_rows["podman-ubuntu-26.04-rootful"]["partial"]
        rootless = open_rows["podman-ubuntu-26.04-rootless"]["partial"]
        self.assertEqual((rootful["maintainedTag"], rootless["maintainedTag"]), ("main", "latest"))
        self.assertTrue(rootless["inJobReadRetryObserved"])
        self.assertIsNone(rootful["observedAliasDigest"])
        self.assertIsNone(rootless["observedAliasDigest"])
        later = {row["imageName"]: row for row in self.rows["52132064361"] if row["imageName"] in open_rows}
        for name, elapsed in (
            ("docker-24-rootful", 18194),
            ("podman-ubuntu-26.04-rootful", 17523),
            ("podman-ubuntu-26.04-rootless", 17351),
        ):
            row = later[name]
            self.assertNotEqual(row["indexDigest"], open_rows[name]["partial"]["expectedIndexDigest"])
            self.assertEqual(row["elapsedToFinalizerSeconds"], elapsed)
            self.assertIsNone(row["sameSubjectRecoverySeconds"])

    def test_each_mixed_failure_needs_one_matching_earlier_observation(self) -> None:
        snapshot = _fixture()
        earlier = next(attempt for attempt in snapshot["attempts"] if attempt["runId"] == "52096707693")
        mixed = {item["imageName"]: item for item in earlier["observations"] if "partial" in item}
        proof = next(item for item in snapshot["planEvidence"] if item["runId"] == earlier["runId"])
        for name, crossed_image in (
            ("docker-24-rootful", "podman-ubuntu-26.04-rootful"),
            ("podman-ubuntu-26.04-rootful", "podman-ubuntu-26.04-rootless"),
            ("podman-ubuntu-26.04-rootless", "docker-24-rootful"),
        ):
            observation = mixed[name]
            crossed = mixed[crossed_image]["partial"]["failedJob"]

            def reported_image(image_name: str = name) -> publication_report.Record:
                return next(
                    row
                    for row in publication_report.report(snapshot)["rows"]
                    if row["runId"] == "52132064361" and row["imageName"] == image_name
                )

            valid = reported_image()
            self.assertIsNotNone(valid["elapsedToFinalizerSeconds"])
            with (
                self.subTest(image=name, issue="crossed job"),
                patch.dict(observation["partial"], {"failedJob": crossed}),
            ):
                row = reported_image()
                self._assert_unproven_comparison(row, "52096707693/1")
                self.assertEqual(row["indexDigest"], valid["indexDigest"])
            with patch.dict(observation["partial"]):
                del observation["partial"]["failedJob"]
                self._assert_unproven_comparison(reported_image(), "52096707693/1")
            with patch.dict(observation):
                del observation["dependencies"]
                self._assert_unproven_comparison(reported_image(), "52096707693/1")
            with patch.dict(
                earlier, {"observations": [item for item in earlier["observations"] if item != observation]}
            ):
                self._assert_unproven_comparison(reported_image(), "52096707693/1")
            competing = {**observation, "partial": {**observation["partial"], "failedJob": crossed}}
            with patch.dict(earlier, {"observations": [*earlier["observations"], competing]}):
                self._assert_unproven_comparison(reported_image(), "52096707693/1")
            with patch.dict(earlier, {"observations": [*earlier["observations"], copy.deepcopy(observation)]}):
                self.assertEqual(reported_image(), valid)
            with (
                patch.dict(observation["partial"], {"failedJob": crossed}),
                patch.dict(proof["images"][name], {"failedJob": crossed}),
            ):
                self._assert_unproven_comparison(reported_image(), "52096707693/1")
            malformed_job = observation["partial"]["failedJob"].rsplit("/", 1)[0] + "/missing"
            with (
                patch.dict(observation["partial"], {"failedJob": malformed_job}),
                patch.dict(proof["images"][name], {"failedJob": malformed_job}),
            ):
                self._assert_unproven_comparison(reported_image(), "52096707693/1")
            with patch.dict(observation["finalizer"], {"jobId": mixed[crossed_image]["finalizer"]["jobId"]}):
                self._assert_unproven_comparison(reported_image(), "52096707693/1")
            for key, value in (
                ("runAttempt", "2"),
                ("runId", "52132064361"),
                ("sourceRevision", "0" * 40),
                ("plan", None),
                ("observedAt", "bad date"),
                ("partial", "missing witness"),
            ):
                with self.subTest(image=name, field=key), patch.dict(observation, {key: value}):
                    self._assert_unproven_comparison(reported_image(), "52096707693/1")

    def test_agreeing_failure_times_must_fit_both_attempts(self) -> None:
        snapshot = _fixture()
        attempts = {item["runId"]: item for item in snapshot["attempts"]}
        earlier, later = attempts["52096707693"], attempts["52132064361"]
        proof = next(item for item in snapshot["planEvidence"] if item["runId"] == earlier["runId"])
        for name in ("docker-24-rootful", "podman-ubuntu-26.04-rootful", "podman-ubuntu-26.04-rootless"):
            image = next(item for item in later["selected"] if item["imageName"] == name)
            observation = next(item for item in earlier["observations"] if item["imageName"] == name)
            failure = proof["images"][name]

            def reported_image(image_name: str = name) -> publication_report.Record:
                return next(
                    row
                    for row in publication_report.report(snapshot)["rows"]
                    if row["runId"] == later["runId"] and row["imageName"] == image_name
                )

            for invalid in ("2026-12-27T18:24:00Z", "2026-12-27T10:43:54Z", "bad date", "2026-12-27T11:04:38", 17):
                with (
                    self.subTest(image=name, failed_at=invalid),
                    patch.dict(failure, {"failedAt": invalid}),
                    patch.dict(image["comparison"], {"failedAt": invalid}),
                ):
                    self._assert_unproven_comparison(reported_image(), "52096707693/1")
            with patch.dict(observation["finalizer"], {"completedAt": earlier["createdAt"]}):
                self._assert_unproven_comparison(reported_image(), "52096707693/1")
            with patch.dict(observation["finalizer"], {"completedAt": failure["failedAt"]}):
                self.assertEqual(reported_image()["elapsedFrom"], failure["failedAt"])
            after_finalizer = "2026-12-27T18:24:00Z"
            with (
                patch.dict(earlier, {"endedAt": after_finalizer}),
                patch.dict(observation["finalizer"], {"completedAt": after_finalizer}),
                patch.dict(failure, {"failedAt": after_finalizer}),
                patch.dict(image["comparison"], {"failedAt": after_finalizer}),
            ):
                self._assert_unproven_comparison(reported_image(), "52096707693/1")
            with patch.dict(observation["partial"], {"failedAt": earlier["createdAt"]}):
                self._assert_unproven_comparison(reported_image(), "52096707693/1")
            with patch.dict(image["comparison"], {"kind": "tracked-input"}):
                del image["comparison"]["failedAt"]
                self._assert_unproven_comparison(reported_image(), "52096707693/1")
                with patch.dict(failure):
                    del failure["failedJob"]
                    del failure["failedAt"]
                    self._assert_unproven_comparison(reported_image(), "52096707693/1")

    def test_invalid_run_clocks_withhold_other_elapsed_claims(self) -> None:
        snapshot = _fixture()
        attempts = {item["runId"]: item for item in snapshot["attempts"]}
        proofs = {item["runId"]: item for item in snapshot["planEvidence"]}
        for invalid in ("bad date", "2026-12-27T12:20:39Z"):
            with (
                self.subTest(baseline=invalid),
                patch.dict(attempts["52101451322"], {"createdAt": invalid}),
                patch.dict(proofs["52101451322"], {"createdAt": invalid}),
            ):
                rows = {
                    row["runId"]: row
                    for row in publication_report.report(snapshot)["rows"]
                    if row["imageName"] == "docker-fedora-44-rootful"
                }
                for run in ("52096707693", "52132064361", "52295370990"):
                    self._assert_unproven_comparison(rows[run], "52101451322/1")
        invalid = "2026-12-27T13:43:37Z"
        with (
            patch.dict(attempts["52108241701"], {"createdAt": invalid}),
            patch.dict(proofs["52108241701"], {"createdAt": invalid}),
        ):
            rows = [row for row in publication_report.report(snapshot)["rows"] if row["runId"] == "52108241701"]
            self.assertEqual(len(rows), 4)
            self.assertTrue(all(row["exactCompletion"] and row["elapsedToFinalizerSeconds"] is None for row in rows))

    def test_immutable_tag_and_hold_remain_open(self) -> None:
        rows = {row["imageName"]: row for row in self.rows["52295370990"]}
        docker28 = rows["docker-28-rootless"]
        self.assertEqual(docker28["status"], "open/uncertain")
        self.assertTrue(docker28["partial"]["occupiedImmutableTag"])
        self.assertIsNone(docker28["indexDigest"])
        self.assertEqual(rows["docker-debian-11-conformance-rootless"]["status"], "open/uncertain")
        self.assertEqual(rows["strukturbo-nautobot"]["status"], "held")


class IndependentCompletionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.snapshot = _fixture()
        self.attempts = {run["runId"]: run for run in self.snapshot["attempts"]}

    def _observation(self, run: str, name: str) -> publication_report.Record:
        return next(item for item in self.attempts[run]["observations"] if item["imageName"] == name)

    def _row(self, run: str, name: str) -> publication_report.Record:
        return next(
            row
            for row in publication_report.report(self.snapshot)["rows"]
            if row["runId"] == run and row["imageName"] == name
        )

    def _assert_unproven(self, row: publication_report.Record) -> None:
        self.assertFalse(row["exactCompletion"])
        self.assertEqual(row["status"], "open/uncertain")
        for field in ("finalizer", "artifact", "indexDigest", "publishedAt", "elapsedToFinalizerSeconds"):
            self.assertIsNone(row[field])
        self.assertNotIn("elapsedFrom", row)

    def test_crossed_mixed_finalizers_fail_with_or_without_the_job_link(self) -> None:
        run = "52132064361"
        names = ("docker-24-rootful", "podman-ubuntu-26.04-rootful", "podman-ubuntu-26.04-rootless")
        for name, other_name in zip(names, (*names[1:], names[0]), strict=True):
            observation = self._observation(run, name)
            other = self._observation(run, other_name)
            self.assertTrue(self._row(run, name)["exactCompletion"])
            for link in (observation["evidence"], other["evidence"]):
                with (
                    self.subTest(image=name, link=link),
                    patch.dict(observation["finalizer"], {"jobId": other["finalizer"]["jobId"]}),
                    patch.dict(observation, {"evidence": link}),
                ):
                    row = self._row(run, name)
                    self._assert_unproven(row)
                    self.assertEqual(row["comparison"]["status"], "open/uncertain")
                    self.assertTrue(self._row(run, other_name)["exactCompletion"])
            with patch.dict(observation["finalizer"], {"completedAt": other["finalizer"]["completedAt"]}):
                self._assert_unproven(self._row(run, name))

    def test_crossed_archive_fields_and_rehashed_receipt_are_unproven(self) -> None:
        run, name = "52295370990", "docker-fedora-44-rootful"
        observation = self._observation(run, name)
        sibling = self._observation(run, "docker-fedora-44-rootless")
        self.assertTrue(self._row(run, name)["exactCompletion"])
        for key in ("id", "evidence", "digest", "receiptDigest"):
            with self.subTest(field=key), patch.dict(observation["artifact"], {key: sibling["artifact"][key]}):
                self._assert_unproven(self._row(run, name))
        with patch.dict(
            observation["artifact"], {key: sibling["artifact"][key] for key in ("id", "evidence", "digest")}
        ):
            self._assert_unproven(self._row(run, name))
        self.assertEqual(observation["receipt"]["componentInputs"], sibling["receipt"]["componentInputs"])
        crossed = {
            **observation["receipt"],
            **{key: sibling["receipt"][key] for key in ("indexDigest", "architectureDigests")},
        }
        receipt_hash = publication_report._receipt_digest(crossed)
        with (
            patch.dict(observation, {"receipt": crossed}),
            patch.dict(observation["artifact"], {"receiptDigest": receipt_hash}),
        ):
            self._assert_unproven(self._row(run, name))

    def test_all_supported_groups_require_unique_exact_completion_proof(self) -> None:
        expected = {"52108241701": 4, "52096707693": 6, "52132064361": 9, "52295370990": 10}
        rows = publication_report.report(self.snapshot)["rows"]
        self.assertEqual(len(rows), 41)
        self.assertEqual(
            {run: sum(row["exactCompletion"] for row in rows if row["runId"] == run) for run in expected}, expected
        )
        evidence = self.snapshot["completionEvidence"]
        with patch.dict(self.snapshot, {"completionEvidence": []}):
            self.assertFalse(any(row["exactCompletion"] for row in publication_report.report(self.snapshot)["rows"]))
        run, name = "52132064361", "docker-24-rootful"
        proof = next(item for item in evidence if item["runId"] == run and item["imageName"] == name)
        conflict = {**proof, "finalizer": {**proof["finalizer"], "jobId": "161262763244"}}
        with patch.dict(self.snapshot, {"completionEvidence": [*evidence, conflict]}):
            self._assert_unproven(self._row(run, name))
        sibling = next(
            item for item in evidence if item["runId"] == run and item["imageName"] == "podman-ubuntu-26.04-rootful"
        )
        for field in ("finalizer", "artifact"):
            with self.subTest(reused=field), patch.dict(proof, {field: sibling[field]}):
                self._assert_unproven(self._row(run, name))
                self._assert_unproven(self._row(run, sibling["imageName"]))
        for field in ("repository", "repositoryId", "sourceRevision", "runId", "runAttempt", "imageName", "image"):
            with self.subTest(field=field), patch.dict(proof, {field: "crossed"}):
                self._assert_unproven(self._row(run, name))

    def test_missing_earlier_completion_proof_withholds_only_historical_timing(self) -> None:
        run, name = "52295370990", "docker-fedora-44-rootful"
        prior_run = "52132064361"
        selected = next(image for image in self.attempts[run]["selected"] if image["imageName"] == name)
        selected["comparison"]["attempt"] = f"{prior_run}/1"
        valid = self._row(run, name)
        self.assertEqual(valid["status"], "superseded-input")
        self.assertIsNotNone(valid["elapsedToFinalizerSeconds"])
        self.snapshot["completionEvidence"] = [
            item
            for item in self.snapshot["completionEvidence"]
            if (item["runId"], item["imageName"]) != (prior_run, name)
        ]
        self._assert_unproven(self._row(prior_run, name))
        row = self._row(run, name)
        self.assertTrue(row["exactCompletion"])
        self.assertEqual(row["indexDigest"], valid["indexDigest"])
        self.assertEqual(row["comparison"]["status"], "open/uncertain")
        self.assertIsNone(row["elapsedToFinalizerSeconds"])


class EvidenceJoinTests(unittest.TestCase):
    def setUp(self) -> None:
        self.snapshot = _fixture()
        self.attempt = self.snapshot["attempts"][2]
        self.snapshot["attempts"] = [self.attempt]
        self.base, self.child = self.attempt["selected"][:2]
        self.base_record, self.child_record = self.attempt["observations"][:2]
        self.plan = next(
            item["images"] for item in self.snapshot["planEvidence"] if item["runId"] == self.attempt["runId"]
        )
        # The historical fixture has explicit empty sets. These dependency graphs are synthetic.
        self._attach_parents(self.child, self.child_record, self.base_record)

    def _attach_parents(
        self,
        image: publication_report.Record,
        observation: publication_report.Record,
        *parents: publication_report.Record,
    ) -> None:
        names = [parent["imageName"] for parent in parents]
        image["dependsOn"] = names.copy()
        self.plan[image["imageName"]]["dependsOn"] = names
        observation["dependencies"] = {
            parent["imageName"]: {
                **{key: self.snapshot[key] for key in ("repository", "repositoryId")},
                **parent["receipt"],
                "plan": self.attempt["plan"],
            }
            for parent in parents
        }

    def _row(self, image: publication_report.Record) -> publication_report.Record:
        return next(
            row for row in publication_report.report(self.snapshot)["rows"] if row["imageName"] == image["imageName"]
        )

    def _retime_synthetic_completion(self, observation: publication_report.Record, timestamp: str) -> None:
        proof = next(
            item
            for item in self.snapshot["completionEvidence"]
            if (item["runId"], item["imageName"]) == (observation["runId"], observation["imageName"])
        )
        observation["receipt"]["publishedAt"] = timestamp
        digest = publication_report._receipt_digest(observation["receipt"])
        for record in (observation, proof):
            record["finalizer"]["completedAt"] = timestamp
            record["artifact"].update(createdAt=timestamp, receiptDigest=digest)

    def test_null_attempt_plan_and_absent_observation_plan_stay_open(self) -> None:
        self.assertEqual(self.attempt["runId"], "52108241701")
        self.assertEqual(self.base["imageName"], "docker-opensuse-tumbleweed-rootful")
        self.attempt["plan"] = None
        del self.base_record["plan"]
        row = self._row(self.base)
        self.assertIsNone(row["plan"])
        self.assertEqual(row["status"], "open/uncertain")
        self.assertFalse(row["exactCompletion"])

    def test_missing_or_invalid_attempt_plan_stays_open(self) -> None:
        del self.attempt["plan"]
        self.assertEqual(self._row(self.base)["status"], "open/uncertain")
        for invalid in ("", " \t", 42):
            with (
                self.subTest(plan=invalid),
                patch.dict(self.attempt, {"plan": invalid}),
                patch.dict(self.base_record, {"plan": invalid}),
            ):
                self.assertEqual(self._row(self.base)["status"], "open/uncertain")

    def test_matching_observation_labels_do_not_replace_independent_plan(self) -> None:
        self.assertTrue(self._row(self.base)["exactCompletion"])
        other = next(proof for proof in self.snapshot["planEvidence"] if proof["runId"] == "52132064361")
        for field, crossed in (
            ("runId", other["runId"]),
            ("runAttempt", "2"),
            ("sourceRevision", other["sourceRevision"]),
            ("plan", other["plan"]),
        ):
            for value in (None, crossed):
                with (
                    self.subTest(field=field, value=value),
                    patch.dict(self.attempt, {field: value}),
                    patch.dict(self.base_record, {field: value}),
                ):
                    self.assertFalse(self._row(self.base)["exactCompletion"])
        with patch.dict(self.base, {"image": "ghcr.io/strukturpiloten/docker-fedora-44-rootful"}):
            self.assertFalse(self._row(self.base)["exactCompletion"])
        with patch.dict(self.snapshot, {"planEvidence": []}):
            self.assertFalse(self._row(self.base)["exactCompletion"])

    def test_duplicate_or_incomplete_selected_image_evidence_refuses_completion(self) -> None:
        evidence = self.snapshot["planEvidence"]
        proof = next(item for item in evidence if item["runId"] == self.attempt["runId"])
        with patch.dict(self.snapshot, {"planEvidence": [*evidence, copy.deepcopy(proof)]}):
            self.assertFalse(self._row(self.base)["exactCompletion"])
        images = proof["images"]
        entry = images[self.base["imageName"]]
        for field in ("image", "inputs", "architectures"):
            with self.subTest(field=field), patch.dict(entry, {field: None}):
                self.assertFalse(self._row(self.base)["exactCompletion"])
        del images[self.base["imageName"]]
        self.assertFalse(self._row(self.base)["exactCompletion"])
        independent = self.attempt["selected"][2]
        self.assertTrue(self._row(independent)["exactCompletion"])

    def test_selected_dependency_requires_complete_exact_evidence(self) -> None:
        self.assertTrue(self._row(self.child)["exactCompletion"])
        binding = self.child_record["dependencies"].pop(self.base["imageName"])
        self.assertFalse(self._row(self.child)["exactCompletion"])
        self.child_record["dependencies"][self.base["imageName"]] = binding
        binding["runAttempt"] = "2"
        self.assertFalse(self._row(self.child)["exactCompletion"])
        binding["runAttempt"] = "1"
        self.attempt["observations"].remove(self.base_record)
        self.assertFalse(self._row(self.child)["exactCompletion"])

    def test_missing_independent_parent_proof_suppresses_dependent_success(self) -> None:
        self.assertTrue(self._row(self.child)["exactCompletion"])
        self.snapshot["completionEvidence"] = [
            item
            for item in self.snapshot["completionEvidence"]
            if (item["runId"], item["imageName"]) != (self.attempt["runId"], self.base["imageName"])
        ]
        for image in (self.base, self.child):
            row = self._row(image)
            self.assertFalse(row["exactCompletion"])
            self.assertEqual(row["status"], "open/uncertain")
            for field in ("indexDigest", "artifact", "publishedAt", "elapsedToFinalizerSeconds"):
                self.assertIsNone(row[field])
        del self.child["dependsOn"]
        self.assertFalse(self._row(self.child)["exactCompletion"])
        del self.child_record["dependencies"]
        self.assertFalse(self._row(self.child)["exactCompletion"])

    def test_authoritative_parent_set_and_consumed_bindings_must_agree(self) -> None:
        child_plan = self.plan[self.child["imageName"]]
        binding = self.child_record["dependencies"][self.base["imageName"]]
        for field, value in (
            ("repository", "unrelated/containers"),
            ("repositoryId", "42"),
            ("plan", "other plan"),
            ("sourceRevision", "0" * 40),
            ("runId", "52132064361"),
            ("runAttempt", "2"),
            ("imageName", self.child["imageName"]),
            ("image", self.child["image"]),
            ("indexDigest", self.child_record["receipt"]["indexDigest"]),
        ):
            with self.subTest(field=field), patch.dict(binding, {field: value}):
                self.assertFalse(self._row(self.child)["exactCompletion"])
        with patch.dict(child_plan):
            del child_plan["dependsOn"]
            self.assertFalse(self._row(self.child)["exactCompletion"])
        extra = self.attempt["selected"][2]["imageName"]
        with patch.dict(self.child_record["dependencies"], {extra: binding}):
            self.assertFalse(self._row(self.child)["exactCompletion"])
        with patch.dict(self.child, {"dependsOn": [self.base["imageName"], extra]}):
            self.assertFalse(self._row(self.child)["exactCompletion"])
        with patch.dict(self.base_record):
            del self.base_record["dependencies"]
            self.assertFalse(self._row(self.base)["exactCompletion"])
            self.assertFalse(self._row(self.child)["exactCompletion"])
        self.assertTrue(self._row(self.child)["exactCompletion"])

    def test_ancestry_is_order_independent_and_cycles_do_not_credit_descendants(self) -> None:
        grandchild, independent = self.attempt["selected"][2:]
        grandchild_record = self.attempt["observations"][2]
        final_time = self.attempt["endedAt"]
        self._retime_synthetic_completion(grandchild_record, final_time)
        self._attach_parents(grandchild, grandchild_record, self.child_record, self.base_record)
        grandchild["dependsOn"].reverse()
        self.attempt["selected"].reverse()
        self.attempt["observations"].reverse()
        self.assertTrue(all(self._row(image)["exactCompletion"] for image in self.attempt["selected"]))
        with (
            patch.dict(self.base, {"held": "Synthetic parent hold"}),
            patch.dict(self.plan[self.base["imageName"]], {"held": True}),
        ):
            self.assertEqual(self._row(self.base)["status"], "held")
            for image in (self.child, grandchild):
                self.assertFalse(self._row(image)["exactCompletion"])
        with patch.dict(
            self.snapshot,
            {
                "completionEvidence": [
                    proof
                    for proof in self.snapshot["completionEvidence"]
                    if proof["imageName"] != self.base["imageName"]
                ]
            },
        ):
            for image in (self.child, grandchild):
                self.assertIsNone(self._row(image)["elapsedToFinalizerSeconds"])
        self._retime_synthetic_completion(self.base_record, final_time)
        self.assertTrue(self._row(self.base)["exactCompletion"])
        self.assertFalse(self._row(self.child)["exactCompletion"])
        self.assertFalse(self._row(grandchild)["exactCompletion"])
        self._retime_synthetic_completion(self.child_record, final_time)
        self.assertTrue(self._row(grandchild)["exactCompletion"])
        self._attach_parents(self.base, self.base_record, self.child_record)
        for image in (self.base, self.child, grandchild):
            row = self._row(image)
            self.assertFalse(row["exactCompletion"])
            self.assertIsNone(row["elapsedToFinalizerSeconds"])
        self.assertTrue(self._row(independent)["exactCompletion"])

    def test_out_of_window_parent_keeps_receipt_but_blocks_descendant_credit(self) -> None:
        plan = next(item for item in self.snapshot["planEvidence"] if item["runId"] == self.attempt["runId"])
        grandchild = self.attempt["selected"][2]
        grandchild_record = self.attempt["observations"][2]
        self._retime_synthetic_completion(grandchild_record, self.attempt["endedAt"])
        self._attach_parents(grandchild, grandchild_record, self.child_record)
        self.assertTrue(self._row(grandchild)["exactCompletion"])

        for start in ("2026-12-27T13:42:42.176119Z", "2026-12-27T13:41:51.407753Z"):
            with (
                self.subTest(start=start),
                patch.dict(self.attempt, {"createdAt": start}),
                patch.dict(plan, {"createdAt": start}),
            ):
                parent = self._row(self.base)
                self.assertTrue(parent["exactCompletion"])
                self.assertEqual(parent["indexDigest"], self.base_record["receipt"]["indexDigest"])
                self.assertEqual(parent["publishedAt"], self.base_record["receipt"]["publishedAt"])
                self.assertIsNone(parent["elapsedToFinalizerSeconds"])
                for image in (self.child, grandchild):
                    row = self._row(image)
                    self.assertEqual(row["status"], "open/uncertain")
                    self.assertFalse(row["exactCompletion"])
                    self.assertIsNone(row["elapsedToFinalizerSeconds"])

        boundary = self.base_record["receipt"]["publishedAt"]
        with patch.dict(self.attempt, {"createdAt": boundary}), patch.dict(plan, {"createdAt": boundary}):
            self.assertTrue(self._row(grandchild)["exactCompletion"])
        with (
            patch.dict(self.attempt, {"createdAt": "2026-12-27T13:41:51"}),
            patch.dict(plan, {"createdAt": "2026-12-27T13:41:51"}),
        ):
            self.assertTrue(self._row(self.base)["exactCompletion"])
            self.assertIsNone(self._row(self.base)["elapsedToFinalizerSeconds"])
            self.assertFalse(self._row(grandchild)["exactCompletion"])

    def test_failure_comparison_uses_the_same_eligible_parent_window(self) -> None:
        self.snapshot = _fixture()
        self.attempt = next(attempt for attempt in self.snapshot["attempts"] if attempt["runId"] == "52096707693")
        self.plan = next(
            item["images"] for item in self.snapshot["planEvidence"] if item["runId"] == self.attempt["runId"]
        )
        name = "docker-24-rootful"
        child = next(image for image in self.attempt["selected"] if image["imageName"] == name)
        child_record = next(item for item in self.attempt["observations"] if item["imageName"] == name)
        parent_record = self.attempt["observations"][0]
        self._attach_parents(child, child_record, parent_record)

        def later_receipt() -> publication_report.Record:
            return next(
                row
                for row in publication_report.report(self.snapshot)["rows"]
                if row["runId"] == "52132064361" and row["imageName"] == name
            )

        self._retime_synthetic_completion(parent_record, self.plan[name]["failedAt"])
        valid = later_receipt()
        self.assertTrue(valid["exactCompletion"])
        self.assertEqual(valid["elapsedToFinalizerSeconds"], 18194)
        for invalid in ("2026-12-27T10:43:54.999999Z", "2026-12-27T11:04:38.000001Z"):
            with self.subTest(finalized_at=invalid):
                self._retime_synthetic_completion(parent_record, invalid)
                row = later_receipt()
                self.assertTrue(row["exactCompletion"])
                self.assertEqual(row["indexDigest"], valid["indexDigest"])
                self.assertEqual(row["comparison"]["status"], "open/uncertain")
                self.assertIsNone(row["elapsedToFinalizerSeconds"])

    def test_matching_base_build_cannot_override_conflicting_finalizer(self) -> None:
        self.base_record["buildResult"] = dict(self.base_record["receipt"])
        self.base_record["finalizer"]["sourceRevision"] = "f" * 40
        self.assertFalse(self._row(self.base)["exactCompletion"])
        self.assertFalse(self._row(self.child)["exactCompletion"])

    def test_crossed_source_plan_attempt_architecture_and_digest(self) -> None:
        controls = (
            ("receipt", "sourceRevision", "f" * 40),
            ("receipt", "runAttempt", "2"),
            ("receipt", "architectureDigests", {"amd64": "sha256:" + "a" * 64}),
            ("receipt", "architectureDigests", {"amd64": "sha256:" + "a" * 64, "ppc64le": "sha256:" + "b" * 64}),
            ("artifact", "runId", "42"),
            ("artifact", "digest", "sha256:unknown"),
            ("buildResult", "indexDigest", "sha256:" + "b" * 64),
            ("buildResult", "architectureDigests", {"amd64": "sha256:" + "b" * 64, "arm64": "sha256:" + "a" * 64}),
        )
        self.base_record["buildResult"] = copy.deepcopy(self.base_record["receipt"])
        for section, key, wrong in controls:
            with self.subTest(section=section, key=key), patch.dict(self.base_record[section], {key: wrong}):
                self.assertFalse(self._row(self.base)["exactCompletion"])
                self.assertFalse(self._row(self.child)["exactCompletion"])
        with patch.dict(self.base_record, {"plan": "other plan"}):
            self.assertFalse(self._row(self.base)["exactCompletion"])

    def test_receipt_digest_rejects_crossed_index_without_separate_build_result(self) -> None:
        self.base_record["receipt"]["indexDigest"] = self.child_record["receipt"]["indexDigest"]
        self.assertFalse(self._row(self.base)["exactCompletion"])

    def test_stale_evidence_exact_duplicate_and_conflicting_duplicate(self) -> None:
        with patch.dict(self.base_record["artifact"], {"expiresAt": "2026-12-27T14:00:00Z"}):
            self.assertFalse(self._row(self.base)["exactCompletion"])
        duplicate = copy.deepcopy(self.base_record)
        self.attempt["observations"].append(duplicate)
        self.assertTrue(self._row(self.base)["exactCompletion"])
        duplicate["finalizer"]["jobId"] = "42"
        self.assertFalse(self._row(self.base)["exactCompletion"])
        self.assertFalse(self._row(self.child)["exactCompletion"])

    def test_partial_subject_with_ambiguous_copy_and_retry_stays_open(self) -> None:
        self.base_record["partial"] = {
            "occupiedImmutableTag": "sha-" + self.attempt["sourceRevision"],
            "copyDisposition": "ambiguous",
            "retryDisposition": "ambiguous",
        }
        self.base_record["finalizer"]["conclusion"] = "skipped"
        row = self._row(self.base)
        self.assertEqual(row["status"], "open/uncertain")
        self.assertEqual(row["partial"], self.base_record["partial"])
        self.assertIsNone(row["indexDigest"])
        self.assertFalse(self._row(self.child)["exactCompletion"])


class SignedPlannerTests(unittest.TestCase):
    def test_overlapping_inputs_reverse_dependencies_and_holds(self) -> None:
        images = [
            {"name": "base", "inputs": ["shared/base/**", "shared/base-own/**"], "build": {"githubActions": False}},
            {
                "name": "child",
                "inputs": ["shared/base/**", "shared/child/**"],
                "dependencies": {"internal": [{"image": "base"}]},
            },
            {"name": "unrelated", "inputs": ["shared/unrelated/**"]},
        ]
        options = engine.PlanOptions(
            event_name="push", ref_name="main", default_branch="main", before=None, sha="fixture", max_stages=None
        )
        with patch.object(engine, "_changed_files", return_value=["shared/base/file", "shared/child/file"]):
            plan = engine._build_plan(images, options)
        self.assertEqual(plan["selection"]["directImages"], ["base", "child"])
        self.assertEqual(plan["selection"]["githubActionsHeldImages"], ["base", "child"])
        self.assertEqual(plan["payloadMatrix"], {"include": []})
        self.assertEqual(plan["images"], [])
        with patch.object(engine, "_changed_files", return_value=["shared/base-own/file"]):
            plan = engine._build_plan(images, options)
        self.assertEqual(plan["selection"]["directImages"], ["base"])
        self.assertEqual(plan["selection"]["githubActionsHeldImages"], ["base", "child"])
        with patch.object(engine, "_changed_files", return_value=["shared/child/file"]):
            plan = engine._build_plan(images, options)
        self.assertEqual(plan["selection"]["directImages"], ["child"])
        self.assertEqual(plan["selection"]["githubActionsHeldImages"], ["child"])
