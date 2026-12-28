"""Bind the one Cosign diagnostic draft to the checked-out GitHub PR preview."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

REPOSITORY = 1275248129
OPENER = 1497405
BASE = "131533a9b3579271e6a0dbbf201593178f8f2464"
TOPIC = "TheRealBecks/issue1004-cosign-diagnostic-131533a9"
MARKER = "containers-cosign-diagnostic-v1"
SHA = re.compile(r"[0-9a-f]{40}")
POSITIVE_ID = re.compile(r"[1-9][0-9]*")
EXPECTED_DELTA = {
    b".github/workflow-templates/ci.yml.j2": b"M",
    b".github/workflows/ci.yml": b"M",
    b"scripts/ci_cosign_diagnostic.py": b"A",
    b"tests/test_ci_cosign_diagnostic.py": b"A",
}
RAW_HEADER = re.compile(rb":(100644|000000) 100644 ([0-9a-f]{40}) ([0-9a-f]{40}) ([MA])")
ZERO = b"0" * 40


def _diagnostic_delta(raw: bytes) -> bool:
    fields = raw.split(b"\0")
    if len(fields) != 2 * len(EXPECTED_DELTA) + 1 or fields[-1]:
        return False
    found = {}
    for header, path in zip(fields[0:-1:2], fields[1:-1:2], strict=True):
        entry = RAW_HEADER.fullmatch(header)
        if entry is None or path in found:
            return False
        mode, old, new, status = entry.groups()
        if new in (ZERO, old) or (mode, old == ZERO) != ((b"000000", True) if status == b"A" else (b"100644", False)):
            return False
        found[path] = status
    return found == EXPECTED_DELTA


def _opened_draft(event: dict, env: Mapping[str, str]) -> bool:
    repository, pr = event["repository"], event["pull_request"]
    number = str(event["number"])
    return (
        env.get("GITHUB_EVENT_NAME") == "pull_request"
        and event["action"] == "opened"
        and env.get("GITHUB_SERVER_URL") == "https://github.com"
        and env.get("GITHUB_REPOSITORY_ID") == str(REPOSITORY)
        and repository["id"] == REPOSITORY
        and repository["default_branch"] == "main"
        and event["sender"]["id"] == pr["user"]["id"] == OPENER
        and env.get("GITHUB_ACTOR_ID") == str(OPENER)
        and POSITIVE_ID.fullmatch(number) is not None
        and str(pr["number"]) == number
        and env.get("GITHUB_REF") == f"refs/pull/{number}/merge"
        and pr["draft"] is True
        and pr["state"] == "open"
        and pr.get("auto_merge") is None
        and pr["head"]["repo"]["id"] == pr["base"]["repo"]["id"] == REPOSITORY
        and pr["head"]["ref"] == TOPIC
        and pr["base"]["ref"] == "main"
        and pr["base"]["sha"] == BASE
        and env.get("GITHUB_RUN_ATTEMPT") == "1"
    )


def diagnostic_ticket(event: dict, env: Mapping[str, str], git: Callable[..., bytes]) -> str | None:
    """Return a run-scoped ticket only for the opener's exact reviewed topic and tree."""
    try:
        if not _opened_draft(event, env):
            return None
        pr = event["pull_request"]
        run = env["GITHUB_RUN_ID"]
        tested, topic = env["GITHUB_SHA"], pr["head"]["sha"]
        lines = pr["body"].splitlines()
        if not POSITIVE_ID.fullmatch(run) or not SHA.fullmatch(tested) or not SHA.fullmatch(topic) or not lines:
            return None
        marker = re.fullmatch(rf"{MARKER} {topic} ([0-9a-f]{{40}})", lines[0])
        if marker is None:
            return None
        tree = marker[1]
        if not _matches_preview(git, tested, topic, tree):
            return None
        event_digest = hashlib.sha256(json.dumps(event, sort_keys=True).encode()).hexdigest()
        return ":".join((run, "1", str(event["number"]), BASE, topic, tested, tree, event_digest))
    except (AttributeError, KeyError, OSError, TypeError, subprocess.SubprocessError) as error:
        sys.stderr.write(f"Cosign diagnostic proof unavailable ({type(error).__name__}).\n")
        return None


def _matches_preview(git: Callable[..., bytes], tested: str, topic: str, tree: str) -> bool:
    if (
        git("rev-parse", "--is-shallow-repository").strip() != b"false"
        or git("rev-parse", "--verify", "HEAD").strip() != tested.encode()
        or git("rev-list", "--parents", "-n", "1", tested).split() != [v.encode() for v in (tested, BASE, topic)]
        or git("rev-list", "--parents", "-n", "1", topic).split() != [topic.encode(), BASE.encode()]
        or any(git("rev-parse", "--verify", f"{rev}^{{tree}}").strip() != tree.encode() for rev in (topic, tested))
    ):
        return False
    raw = git(
        "diff-tree",
        "-r",
        "--raw",
        "--no-commit-id",
        "--no-abbrev",
        "-z",
        "--no-renames",
        "--no-relative",
        "--ignore-submodules=none",
        BASE,
        tested,
        "--",
    )
    return _diagnostic_delta(raw)


def _git(*args: str) -> bytes:
    return subprocess.check_output(["git", "--no-replace-objects", *args])  # noqa: S603, S607


def main() -> None:
    """Write the optional ticket to the ordinary validation job's output."""
    try:
        event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes())
        ticket = diagnostic_ticket(event, os.environ, _git)
    except (KeyError, OSError, ValueError) as error:
        sys.stderr.write(f"Cosign diagnostic event unavailable ({type(error).__name__}).\n")
        ticket = None
    if ticket is None:
        sys.stderr.write("Cosign diagnostic ineligible. Ordinary validation continues.\n")
        return
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
        output.write(f"ticket={ticket}\n")


if __name__ == "__main__":
    main()
