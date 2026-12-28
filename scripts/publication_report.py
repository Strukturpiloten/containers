"""Report per-image publication from a bounded, previously verified local snapshot."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import sys
from collections import Counter
from contextlib import suppress
from graphlib import CycleError, TopologicalSorter
from pathlib import Path
from typing import Any

Record = dict[str, Any]
_REVISION = re.compile(r"[0-9a-f]{40}")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_NATIVE_PAIR = {"amd64", "arm64"}
_IDENTITY_FIELDS = ("imageName", "image", "sourceRevision", "runId", "runAttempt")
_REPOSITORY_FIELDS = ("repository", "repositoryId")
_COMPLETION_WITNESSES = (("finalizer", "jobId"), ("artifact", "id"))
_FINALIZER_FIELDS = ("jobId", "conclusion", "completedAt", "evidence")
_ARTIFACT_FIELDS = (
    "id",
    "digest",
    "receiptDigest",
    "createdAt",
    "expiresAt",
    "savedAt",
    "nonexpiredAtCapture",
    "evidence",
)
_PLAN_FIELDS = ("runId", "runAttempt", "sourceRevision", "plan", "createdAt", "before", "pushId", "pushEventId")
_COMPARISON_KINDS = ("tracked-input", "superseding-input", "later-publication")
_SELECTED_IMAGE_FIELDS = frozenset(
    {"imageName", "image", "inputs", "architectures", "dependsOn", "held", "holdEvidence", "comparison"}
)


def _time(value: str) -> dt.datetime:
    timestamp = dt.datetime.fromisoformat(value)
    if timestamp.utcoffset() is None:
        msg = "evidence timestamps must include an offset"
        raise ValueError(msg)
    return timestamp


def _evidence_time(value: object) -> dt.datetime | None:
    if isinstance(value, str):
        try:
            return _time(value)
        except ValueError:
            return None
    return None


def _attempt_window(attempt: Record, as_of: dt.datetime) -> tuple[dt.datetime, dt.datetime] | None:
    start = _evidence_time(attempt.get("createdAt"))
    observed = _evidence_time(attempt.get("observedAt"))
    ended = attempt.get("endedAt")
    end = observed if ended is None else _evidence_time(ended)
    if start and end and observed and start <= end <= observed <= as_of:
        return start, end
    return None


def _publication_in_window(attempt: Record, receipt: Record, finalizer: Record, as_of: dt.datetime) -> bool:
    window = _attempt_window(attempt, as_of)
    published = _evidence_time(receipt.get("publishedAt"))
    completed = _evidence_time(finalizer.get("completedAt"))
    return bool(window and published and completed and window[0] <= published <= completed <= window[1])


def _timed_parent_rows(rows: dict[str, Record], attempt: Record, as_of: dt.datetime) -> dict[str, Record]:
    # A verified receipt can stand on its own without supplying eligible parent timing.
    return {
        name: row
        for name, row in rows.items()
        if row["exactCompletion"] and _publication_in_window(attempt, row, row["finalizer"], as_of)
    }


def _same_identity(record: Record, expected: Record) -> bool:
    return all(record.get(key) == expected[key] for key in _IDENTITY_FIELDS)


def _digest(value: object) -> bool:
    return isinstance(value, str) and _DIGEST.fullmatch(value) is not None


def _valid_plan_reference(reference: object) -> bool:
    return isinstance(reference, str) and bool(reference.strip())


def _run_job_reference(reference: object, run_id: str) -> bool:
    if not isinstance(reference, str):
        return False
    _, locator, job_id = reference.rpartition(f"/actions/runs/{run_id}/job/")
    return bool(locator and job_id.isascii() and job_id.isdecimal())


def _attempt_key(attempt: Record) -> str:
    return f"{attempt.get('runId')}/{attempt.get('runAttempt')}"


def _completion_key(record: Record) -> tuple[str, ...]:
    values = tuple(record.get(key) for key in (*_REPOSITORY_FIELDS, *_IDENTITY_FIELDS))
    return values if all(_valid_plan_reference(value) for value in values) else ()


def _completion_proofs(items: list[Record]) -> dict[tuple[str, ...], Record]:
    keys = Counter()
    references = Counter()
    candidates = []
    for item in items:
        if not isinstance(item, dict) or not (key := _completion_key(item)):
            continue
        witnesses = []
        for field, identifier in _COMPLETION_WITNESSES:
            record = item.get(field)
            value = record.get(identifier) if isinstance(record, dict) else None
            if _valid_plan_reference(value):
                witnesses.append((item["repositoryId"], field, value))
        keys[key] += 1
        references.update(witnesses)
        candidates.append((key, item, witnesses))
    return {
        key: item
        for key, item, witnesses in candidates
        if keys[key] == 1
        and len(witnesses) == len(_COMPLETION_WITNESSES)
        and all(references[reference] == 1 for reference in witnesses)
    }


def _bound_plan(attempt: Record, evidence: Record) -> Record:
    revisions = (evidence.get("sourceRevision"), evidence.get("sourceTree"))
    basis = evidence.get("basis")
    witness = ("before", "pushId", "pushEventId") if basis == "signed-push-replay" else ("plannerJob",)
    if (
        basis not in ("signed-push-replay", "observed-planner")
        or (basis == "signed-push-replay") != (attempt.get("jobsCount") == 0)
        or not all(
            _valid_plan_reference(evidence.get(key)) for key in ("runId", "runAttempt", "plan", "createdAt", *witness)
        )
        or not all(isinstance(value, str) and _REVISION.fullmatch(value) for value in revisions)
        or any(evidence.get(key) != attempt.get(key) for key in _PLAN_FIELDS)
    ):
        return {}
    if basis == "signed-push-replay":
        locator = f"/compare/{evidence['before']}...{evidence['sourceRevision']}"
    else:
        locator = f"/actions/runs/{evidence['runId']}/job/{evidence['plannerJob']}"
    if not evidence["plan"].endswith(locator):
        return {}
    images = evidence.get("images")
    return images if isinstance(images, dict) else {}


def _parent_names(value: object) -> frozenset[str] | None:
    if not isinstance(value, list) or not all(_valid_plan_reference(name) for name in value):
        return None
    names = frozenset(value)
    return names if len(names) == len(value) else None


def _bound_image(plan: Record, candidate: Record) -> Record:
    image = plan.get(candidate.get("imageName"))
    parents = _parent_names(image.get("dependsOn")) if isinstance(image, dict) else None
    if (
        parents is None
        or parents != _parent_names(candidate.get("dependsOn"))
        or any(
            image.get(key) is None or image[key] != candidate.get(key) for key in ("image", "inputs", "architectures")
        )
        or image.get("held", False) != bool(candidate.get("held"))
    ):
        return {}
    return image


def _matching_subject(receipt: Record, planned: Record) -> bool:
    platforms = receipt.get("architectureDigests") or {}
    inputs = receipt.get("componentInputs") or {}
    return (
        _same_identity(receipt, planned)
        and set(platforms) == set(planned["architectures"]) == _NATIVE_PAIR
        and all(_digest(digest) for digest in (receipt.get("indexDigest"), *platforms.values()))
        and all(inputs.get(name) == value for name, value in planned["inputs"].items())
    )


def _receipt_digest(receipt: Record) -> str:
    payload = json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode()
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def _bounded_timestamps(observation: Record, as_of: dt.datetime) -> bool:
    receipt, finalizer, artifact = (observation[key] for key in ("receipt", "finalizer", "artifact"))
    required = (
        receipt.get("publishedAt"),
        finalizer.get("completedAt"),
        artifact.get("savedAt"),
        observation.get("observedAt"),
    )
    published, completed, saved, observed = map(_evidence_time, required)
    if not (published and completed and saved and observed and published <= completed <= saved <= observed <= as_of):
        return False
    created = _evidence_time(artifact.get("createdAt"))
    expires = _evidence_time(artifact.get("expiresAt"))
    return (
        (artifact.get("createdAt") is None or bool(created and published <= created <= completed))
        and (artifact.get("expiresAt") is None or bool(expires and saved < expires))
        and artifact.get("nonexpiredAtCapture") is True
    )


def _matches_completion(observation: Record, row: Record, proof: Record) -> bool:
    job, archive = proof.get("finalizer"), proof.get("artifact")
    if not isinstance(job, dict) or not isinstance(archive, dict):
        return False
    job_link, archive_link = job.get("evidence"), archive.get("evidence")
    archive_id = archive.get("id")
    identity = {key: row[key] for key in _IDENTITY_FIELDS}
    return (
        job.keys() == set(_FINALIZER_FIELDS)
        and archive.keys() == set(_ARTIFACT_FIELDS)
        and _run_job_reference(job_link, row["runId"])
        and job_link == observation.get("evidence")
        and job_link.endswith(f"/job/{job['jobId']}")
        and isinstance(archive_id, str)
        and archive_id.isascii()
        and archive_id.isdecimal()
        and isinstance(archive_link, str)
        and archive_link.endswith(f"/actions/runs/{row['runId']}/artifacts/{archive_id}")
        and observation["finalizer"]
        == {**identity, **{key: job[key] for key in _FINALIZER_FIELDS if key != "evidence"}}
        and observation["artifact"] == {**identity, **archive}
        and observation.get("observedAt") == proof.get("observedAt")
        and observation.get("matchedAliasReadbacks") == proof.get("matchedAliasReadbacks")
    )


def _completion_problem(observation: Record, row: Record, proof: Record, as_of: dt.datetime) -> str | None:
    receipt, finalizer, artifact = (observation.get(key) for key in ("receipt", "finalizer", "artifact"))
    plan = row["plan"]
    if not _valid_plan_reference(plan) or observation.get("plan") != plan or not _same_identity(observation, row):
        return "observation does not bind the exact plan, image, source and attempt"
    if not all(isinstance(item, dict) and item for item in (receipt, finalizer, artifact)) or (
        finalizer.get("conclusion") != "success"
    ):
        return observation.get("reason", "successful finalizer and archived result are required")
    if (
        not _matches_completion(observation, row, proof)
        or not artifact.get("id")
        or not _digest(artifact.get("digest"))
        or artifact.get("receiptDigest") != _receipt_digest(receipt)
        or not _matching_subject(receipt, row)
    ):
        return "observation lacks matching independent finalizer and release-result evidence"
    if "buildResult" in observation:
        build = observation["buildResult"]
        fields = ("indexDigest", "architectureDigests", "componentInputs")
        if (
            not isinstance(build, dict)
            or not _same_identity(build, row)
            or any(build.get(key) != receipt.get(key) for key in fields)
        ):
            return "build result conflicts with the finalizer receipt"
    if not _bounded_timestamps(observation, as_of):
        return "publication, finalizer or artifact capture timestamps conflict or are stale"
    return None


def _image_observations(attempt: Record, name: object) -> list[Record]:
    observations = []
    for observation in attempt.get("observations") or []:
        if isinstance(observation, dict) and observation.get("imageName") == name and observation not in observations:
            observations.append(observation)
    return observations


def _image_row(attempt: Record, planned: Record, plan: Record, proof: Record, as_of: dt.datetime) -> Record:
    name = planned.get("imageName")
    observations = _image_observations(attempt, name)
    observed = observations[0] if len(observations) == 1 else {}
    finalizer = observed.get("finalizer")
    completion_claim = (
        "receipt" in observed
        or "artifact" in observed
        or (isinstance(finalizer, dict) and finalizer.get("conclusion") == "success")
    )
    row = {
        **{key: value for key, value in planned.items() if key in _SELECTED_IMAGE_FIELDS},
        "imageName": name,
        "image": planned.get("image"),
        **{key: attempt[key] for key in ("sourceRevision", "runId", "runAttempt", "plan")},
        "observedAt": observed.get("observedAt", attempt.get("observedAt")),
        "evidence": attempt["evidence"] if completion_claim else observed.get("evidence", attempt["evidence"]),
        "finalizer": None if completion_claim else finalizer,
        "indexDigest": None,
        "architectureDigests": None,
        "publishedAt": None,
        "artifact": None,
        "elapsedToFinalizerSeconds": None,
        "exactCompletion": False,
    }
    if "partial" in observed:
        row["partial"] = observed["partial"]
    if not _bound_image(plan, planned):
        return {
            **row,
            "status": "open/uncertain",
            "reason": "plan evidence does not bind this attempt, source and image",
        }
    if planned.get("held"):
        return {**row, "status": "held", "reason": planned["held"]}
    if len(observations) > 1:
        return {**row, "status": "open/uncertain", "reason": "conflicting saved observations"}
    if not observed:
        return {**row, "status": "open/uncertain", "reason": attempt.get("reason", "no saved observation")}
    problem = _completion_problem(observed, row, proof, as_of)
    if problem:
        return {**row, "status": "open/uncertain", "reason": problem}
    receipt = observed["receipt"]
    if "matchedAliasReadbacks" in observed:
        row["matchedAliasReadbacks"] = observed["matchedAliasReadbacks"]
    return {
        **row,
        "evidence": observed["evidence"],
        "finalizer": observed["finalizer"],
        **{key: receipt[key] for key in ("indexDigest", "architectureDigests", "publishedAt")},
        "artifact": observed["artifact"],
        "status": "exact-completion",
        "reason": "saved release-result and successful finalizer for this exact source and attempt",
        "exactCompletion": True,
    }


def _consumed_parents(
    row: Record, attempt: Record, plan: Record, timed_parents: dict[str, Record], repository: Record
) -> frozenset[str] | None:
    bound = _bound_image(plan, row)
    parents = _parent_names(bound.get("dependsOn"))
    observations = _image_observations(attempt, row["imageName"])
    if parents is None or len(observations) != 1:
        return None
    bindings = observations[0].get("dependencies")
    if not isinstance(bindings, dict) or bindings.keys() != parents:
        return None
    cutoff = _evidence_time(row.get("publishedAt") if row["exactCompletion"] else bound.get("failedAt"))
    for dependency in parents:
        base = timed_parents.get(dependency)
        binding = bindings[dependency]
        if (
            not base
            or not isinstance(binding, dict)
            or any(binding.get(key) != value for key, value in repository.items())
            or not _same_identity(binding, base)
            or binding.get("plan") != base["plan"]
            or binding.get("indexDigest") != base["indexDigest"]
        ):
            return None
        finalized = _evidence_time(base["finalizer"].get("completedAt"))
        if not cutoff or not finalized or finalized > cutoff:
            return None
    return parents


def _verified_ancestry(
    rows: dict[str, Record], attempt: Record, plan: Record, repository: Record, as_of: dt.datetime
) -> set[str]:
    timed_parents = _timed_parent_rows(rows, attempt, as_of)
    parents_by_image = {}
    for name, row in rows.items():
        if (
            row["exactCompletion"]
            and (parents := _consumed_parents(row, attempt, plan, timed_parents, repository)) is not None
        ):
            parents_by_image[name] = parents
    graph = TopologicalSorter(parents_by_image)
    # A cycle blocks its own descendants while leaving unrelated ready nodes available.
    with suppress(CycleError):
        graph.prepare()
    verified = set()
    while graph.is_active():
        ready = graph.get_ready()
        verified.update(name for name in ready if name in parents_by_image and parents_by_image[name] <= verified)
        graph.done(*ready)
    return verified


def _rows(
    attempt: Record, plan: Record, repository: Record, completions: dict[tuple[str, ...], Record], as_of: dt.datetime
) -> dict[str, Record]:
    observed = _evidence_time(attempt.get("observedAt"))
    if not observed or observed > as_of:
        plan = {}
    images = attempt["selected"]
    rows = {}
    for image in images:
        key = _completion_key(
            {**attempt, **repository, "imageName": image.get("imageName"), "image": image.get("image")}
        )
        rows[image.get("imageName")] = _image_row(attempt, image, plan, completions.get(key, {}), as_of)
    if len(rows) != len(images):
        msg = "duplicate image in the saved plan"
        raise ValueError(msg)
    verified = _verified_ancestry(rows, attempt, plan, repository, as_of)
    for name, row in rows.items():
        if row["exactCompletion"] and name not in verified:
            row.update(
                status="open/uncertain",
                exactCompletion=False,
                reason="selected dependency evidence is incomplete or conflicts",
                indexDigest=None,
                architectureDigests=None,
                publishedAt=None,
                artifact=None,
            )
            row.pop("matchedAliasReadbacks", None)
    return rows


def _failure_observed(
    baseline: Record, subject: Record, observation: Record, failure: Record, as_of: dt.datetime
) -> bool:
    job, failed_at = failure["failedJob"], failure["failedAt"]
    partial, finalizer = observation.get("partial"), observation.get("finalizer")
    if (
        not _same_identity(observation, subject)
        or observation.get("plan") != subject["plan"]
        or not isinstance(partial, dict)
        or partial.get("failedJob") != job
        or ("failedAt" in partial and partial["failedAt"] != failed_at)
        or ("failedJob" in observation and observation["failedJob"] != job)
        or ("failedAt" in observation and observation["failedAt"] != failed_at)
        or not isinstance(finalizer, dict)
        or not _same_identity(finalizer, subject)
        or finalizer.get("conclusion") != "skipped"
    ):
        return False
    skipped_ref = observation.get("evidence")
    if (
        not _run_job_reference(skipped_ref, baseline["runId"])
        or not skipped_ref.endswith(f"/job/{finalizer.get('jobId')}")
        or skipped_ref == job
    ):
        return False
    failed = _evidence_time(failed_at)
    skipped = _evidence_time(finalizer.get("completedAt"))
    observed = _evidence_time(observation.get("observedAt"))
    window = _attempt_window(baseline, as_of)
    return bool(
        window
        and failed
        and skipped
        and observed
        and window[0] <= failed <= skipped <= window[1]
        and skipped <= observed <= as_of
    )


def _bound_comparison(row: Record, comparison: Record, baseline: Record, plan: Record, as_of: dt.datetime) -> Record:
    original = next((image for image in baseline.get("selected", []) if image.get("imageName") == row["imageName"]), {})
    bound = _bound_image(plan, original)
    if not bound or bound["image"] != row["image"] or not _attempt_window(baseline, as_of):
        return {}
    origin = {key: baseline[key] for key in ("sourceRevision", "runId", "runAttempt", "plan", "evidence")}
    subject = {
        **{key: baseline.get(key) for key in _PLAN_FIELDS},
        **origin,
        "imageName": row["imageName"],
        "image": bound["image"],
        "inputs": bound["inputs"],
    }
    if any(key in comparison and comparison[key] != value for key, value in subject.items()):
        return {}
    observations = _image_observations(baseline, row["imageName"])
    observed = observations[0] if len(observations) == 1 else {}
    result = {"attempt": _attempt_key(baseline), "kind": comparison["kind"]}
    if comparison["kind"] == "later-publication":
        failed_job = bound.get("failedJob")
        failed_at = bound.get("failedAt")
        if (
            not _run_job_reference(failed_job, baseline["runId"])
            or not failed_at
            or comparison.get("failedAt") != failed_at
            or ("failedJob" in comparison and comparison["failedJob"] != failed_job)
            or sum(image.get("failedJob") == failed_job for image in plan.values() if isinstance(image, dict)) != 1
            or not _failure_observed(baseline, subject, observed, bound, as_of)
            or _time(failed_at) > _time(row["publishedAt"])
        ):
            return {}
        result["failedAt"] = failed_at
        if "failedJob" in comparison:
            result["failedJob"] = failed_job
    elif any("failedAt" in record or "failedJob" in record for record in (comparison, bound)):
        return {}
    return {**result, **origin, "inputs": bound["inputs"]}


def _baseline_supported(
    kind: str, name: str, context: tuple[Record, Record, dict[str, Record]], repository: Record, as_of: dt.datetime
) -> bool:
    baseline, plan, rows = context
    earlier = rows.get(name, {})
    if kind == "later-publication":
        if not earlier or earlier.get("held"):
            return False
        timed_parents = _timed_parent_rows(rows, baseline, as_of)
        return _consumed_parents(earlier, baseline, plan, timed_parents, repository) is not None
    if baseline.get("jobsCount") == 0:
        return _parent_names(earlier.get("dependsOn")) == frozenset()
    return bool(
        earlier.get("exactCompletion") and _publication_in_window(baseline, earlier, earlier["finalizer"], as_of)
    )


def _compare(
    row: Record,
    attempt: Record,
    contexts: dict[str, tuple[Record, Record, dict[str, Record]]],
    as_of: dt.datetime,
    repository: Record,
) -> None:
    start = attempt.get("createdAt")
    timed = row["exactCompletion"] and _publication_in_window(attempt, row, row["finalizer"], as_of)
    if "comparison" in row:
        supplied = row["comparison"]
        comparison = supplied if isinstance(supplied, dict) else {}
        key = comparison.get("attempt")
        key = key if isinstance(key, str) else None
        kind = comparison.get("kind")
        kind = kind if kind in _COMPARISON_KINDS else None
        context = contexts.get(key, ({}, {}, {}))
        baseline, baseline_plan, _ = context
        proven = (
            _bound_comparison(row, comparison, baseline, baseline_plan, as_of)
            if timed and kind and _baseline_supported(kind, row["imageName"], context, repository, as_of)
            else {}
        )
        if not proven:
            row["comparison"] = {
                "attempt": key,
                "kind": kind,
                "plan": None,
                "status": "open/uncertain",
                "reason": "historical comparison lacks matching baseline plan evidence",
            }
            return
        row["comparison"] = proven
        if kind == "later-publication":
            row["reason"] = "later source completed with a different subject"
            row["sameSubjectRecoverySeconds"] = None
            start = proven["failedAt"]
        elif row["sourceRevision"] != proven["sourceRevision"] and row["inputs"] and proven["inputs"]:
            own_start = _time(attempt["createdAt"])
            baseline_start = _time(baseline["createdAt"])
            matches = row["inputs"] == proven["inputs"]
            if baseline_start < own_start and matches:
                row.update(status="later-matching-input", reason="later source completed with the same tracked input")
                start = baseline["createdAt"]
            elif baseline_start < own_start and kind == "superseding-input":
                row.update(
                    status="superseded-input", reason="later source completed with the superseding tracked input"
                )
            elif own_start < baseline_start and not matches:
                row.update(status="earlier-different-input", reason="earlier receipt has a different tracked input")
    if timed:
        row["elapsedFrom"] = start
        row["elapsedToFinalizerSeconds"] = int((_time(row["finalizer"]["completedAt"]) - _time(start)).total_seconds())


def report(snapshot: Record) -> Record:
    """Join saved plan entries to observations and keep each source and attempt visible."""
    if snapshot["schemaVersion"] != 1:
        msg = "unsupported publication snapshot schema"
        raise ValueError(msg)
    as_of = _time(snapshot["asOf"])
    attempts = {
        _attempt_key(item): {
            **item,
            **{key: item.get(key) for key in ("runId", "runAttempt", "sourceRevision", "plan")},
        }
        for item in snapshot["attempts"]
    }
    if len(attempts) != len(snapshot["attempts"]):
        msg = "duplicate run and attempt in the snapshot"
        raise ValueError(msg)
    evidence = {}
    for item in snapshot.get("planEvidence") or []:
        key = _attempt_key(item)
        evidence[key] = {} if key in evidence else item
    completions = _completion_proofs(snapshot.get("completionEvidence") or [])
    repository = {key: snapshot.get(key) for key in _REPOSITORY_FIELDS}
    contexts = {}
    for key, attempt in attempts.items():
        plan = _bound_plan(attempt, evidence.get(key, {}))
        contexts[key] = (attempt, plan, _rows(attempt, plan, repository, completions, as_of))
    summaries = []
    rows = []
    for attempt, _, image_rows in contexts.values():
        summaries.append({key: value for key, value in attempt.items() if key not in {"selected", "observations"}})
        for row in image_rows.values():
            _compare(row, attempt, contexts, as_of, repository)
            rows.append(row)
    return {**snapshot, "attempts": summaries, "rows": rows}


def main() -> int:
    """Read a local snapshot and write JSON to standard output."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", type=Path, help="saved publication evidence JSON")
    args = parser.parse_args()
    try:
        result = report(json.loads(args.snapshot.read_text(encoding="utf-8")))
    except (OSError, KeyError, TypeError, ValueError, StopIteration) as error:
        sys.stderr.write(f"Invalid publication snapshot: {error}\n")
        return 1
    sys.stdout.write(json.dumps(result, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
