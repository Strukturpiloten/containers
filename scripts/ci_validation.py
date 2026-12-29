"""Select and run the focused validation profile from the protected event base."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT_IGNORE = ".gitignore"
SHA = re.compile(r"[0-9a-f]{40}")
POSITIVE_ID = re.compile(r"[1-9][0-9]*")
REPOSITORY_ID = "1275248129"
COSIGN_RELEASE = "v3.1.7"
COSIGN_RELEASE_ID = "486746755"
COSIGN_ASSET_ID = "896918533"
COSIGN_DIGEST = "51c91de4d1a42872db0067b48518175e8cb08f6c1d53c21bdc8cb1c552f53afe"
ROOT_IGNORE_EDIT = re.compile(rb":(100644|100755) \1 [0-9a-f]{40} [0-9a-f]{40} M\0\.gitignore\0")
COSIGN_EDIT = re.compile(
    rb":100644 100644 ([0-9a-f]{40}) ([0-9a-f]{40}) M\0\.github/actions/publish-image/action\.yml\0"
)
COSIGN_INPUT = re.compile(
    rb"^    - name: Install Cosign\n"
    rb"      uses: sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab # v4\.1\.4\n"
    rb"      with:\n"
    rb"        cosign-release: (v3\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*))$",
    re.MULTILINE,
)


def _git(root: Path, *args: str, stdin: bytes | None = None, check: bool = True) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(  # noqa: S603 - Git receives separate arguments, never a shell.
        ["git", "--no-replace-objects", *args],  # noqa: S607
        cwd=root,
        input=stdin,
        capture_output=True,
        check=check,
    )


def _raw_delta(root: Path, event: str, before: str, tested: str) -> bytes:
    if event not in {"pull_request", "merge_group"} or not SHA.fullmatch(before) or not SHA.fullmatch(tested):
        return b""
    try:
        if (
            _git(root, "rev-parse", "--is-shallow-repository").stdout.strip() != b"false"
            or _git(root, "rev-parse", "--verify", "HEAD").stdout.strip() != tested.encode()
            or _git(root, "rev-parse", "--verify", f"{before}^{{commit}}").stdout.strip() != before.encode()
        ):
            return b""
        if (
            event == "pull_request"
            and _git(root, "rev-parse", "--verify", f"{tested}^1").stdout.strip() != before.encode()
        ):
            return b""
        _git(root, "merge-base", "--is-ancestor", before, tested)

        # Compare the complete trees. A pathspec or names-only diff would lose evidence.
        return _git(
            root,
            "diff-tree",
            "-r",
            "--raw",
            "--no-commit-id",
            "--no-abbrev",
            "-z",
            "--no-renames",
            "--no-relative",
            "--ignore-submodules=none",
            before,
            tested,
            "--",
        ).stdout
    except (OSError, subprocess.SubprocessError) as error:
        sys.stderr.write(f"Validation comparison unavailable ({error}).\n")
        return b""


def _qualified_cosign_edit(old: bytes, new: bytes) -> bool:
    old_inputs, new_inputs = list(COSIGN_INPUT.finditer(old)), list(COSIGN_INPUT.finditer(new))
    if len(old_inputs) != 1 or len(new_inputs) != 1:
        return False
    prior, proposed = old_inputs[0], new_inputs[0]
    release = proposed[1]
    return (
        prior[1] == b"v3.1.4"
        and release == COSIGN_RELEASE.encode()
        and old[: prior.start(1)] + release + old[prior.end(1) :] == new
    )


def _event_parents(event: str, before: str, tested: str) -> list[str] | None:
    if (
        os.environ.get("REPOSITORY_ID") != REPOSITORY_ID
        or os.environ.get("EVENT_REPOSITORY_ID") != REPOSITORY_ID
        or os.environ.get("DEFAULT_BRANCH") != "main"
    ):
        return None
    pr_base = (os.environ.get("PR_BASE_SHA", ""), os.environ.get("PR_BASE_REF", ""))
    group_base = (os.environ.get("MERGE_GROUP_BASE_SHA", ""), os.environ.get("MERGE_GROUP_BASE_REF", ""))
    pr_repository = os.environ.get("PR_BASE_REPOSITORY_ID", "")
    topic = os.environ.get("PR_HEAD", "")
    group = os.environ.get("MERGE_GROUP_HEAD", "")
    if (
        event == "pull_request"
        and pr_base == (before, "main")
        and pr_repository == REPOSITORY_ID
        and SHA.fullmatch(topic)
        and not (group or any(group_base))
    ):
        return [tested, before, topic]
    if (
        event == "merge_group"
        and group_base == (before, "refs/heads/main")
        and os.environ.get("EVENT_ACTION") == "checks_requested"
        and group == tested
        and not (topic or pr_repository or any(pr_base))
    ):
        # This checks the tested squash graph. Integration verifies actual queue membership.
        return [tested, before]
    return None


def cosign_release_profile(root: Path, event: str, before: str, tested: str) -> str:
    """Select the qualified release delta on a verified protected event graph."""
    expected_parents = _event_parents(event, before, tested)
    run = os.environ.get("GITHUB_RUN_ID", "")
    attempt = os.environ.get("GITHUB_RUN_ATTEMPT", "")
    if expected_parents is None or not all(POSITIVE_ID.fullmatch(value) for value in (run, attempt)):
        return "full"

    delta = _raw_delta(root, event, before, tested)
    edit = COSIGN_EDIT.fullmatch(delta)
    if edit is None:
        return "full"
    try:
        parents = _git(root, "rev-list", "--parents", "-n", "1", tested).stdout.decode("ascii").split()
        tree = _git(root, "rev-parse", "--verify", f"{tested}^{{tree}}").stdout.decode("ascii").strip()
        if parents != expected_parents or not SHA.fullmatch(tree):
            return "full"
        old, new = [_git(root, "cat-file", "blob", blob.decode("ascii")).stdout for blob in edit.groups()]
    except (OSError, UnicodeError, subprocess.SubprocessError) as error:
        sys.stderr.write(f"Cosign release comparison unavailable ({error}).\n")
        return "full"

    if not _qualified_cosign_edit(old, new):
        return "full"

    identity = (REPOSITORY_ID, event, before, tested, run, attempt, tree)
    qualification = (COSIGN_RELEASE, COSIGN_RELEASE_ID, COSIGN_ASSET_ID, COSIGN_DIGEST)
    proof = json.dumps([identity, qualification, expected_parents, delta.hex()])
    binding = (*identity, hashlib.sha256(proof.encode()).hexdigest())
    return ":".join(("cosign-release", *qualification, *binding))


def _check_ignored(root: Path, paths: dict[str, bool]) -> None:
    result = _git(
        root,
        "-c",
        f"core.excludesFile={os.devnull}",
        "check-ignore",
        "--no-index",
        "--stdin",
        "-z",
        stdin=b"".join(path.encode() + b"\0" for path in paths),
        check=False,
    )
    if result.returncode not in {0, 1}:
        raise subprocess.CalledProcessError(result.returncode, result.args, stderr=result.stderr)
    ignored = set(result.stdout.decode().split("\0")) - {""}
    mismatches = [path for path, expected in paths.items() if (path in ignored) != expected]
    if mismatches:
        msg = f"Unexpected Git ignore behavior for: {', '.join(mismatches)}"
        raise ValueError(msg)


def _validate_ignore_rules(content: bytes) -> None:
    with tempfile.TemporaryDirectory() as directory:
        fixture = Path(directory)
        _git(fixture, "init", "--quiet", "--template=")
        (fixture / ROOT_IGNORE).write_bytes(content)
        plain_tmp = fixture / "tmp"
        plain_tmp.touch()
        _check_ignored(fixture, {"tmp": False})
        plain_tmp.unlink()

        paths = {
            "tmp/scratch.txt": True,
            "tests/tmp/fixture.txt": False,
            ".env": True,
            "tests/private.env": True,
            ".build-sources/source.txt": True,
            "shared/oci-labels.env": False,
            "scripts/container_engine.py": False,
        }
        for path in paths:
            file = fixture / path
            file.parent.mkdir(parents=True, exist_ok=True)
            file.touch()
        _check_ignored(fixture, paths)


def validation_profile(root: Path, event: str, before: str, tested: str) -> str:
    """Return the profile after its focused checks pass, or raise on a check failure."""
    if not ROOT_IGNORE_EDIT.fullmatch(_raw_delta(root, event, before, tested)):
        return "full"

    _git(root, "diff", "--check", "--text", "--no-ext-diff", before, tested, "--", ROOT_IGNORE)
    _validate_ignore_rules(_git(root, "show", f"{tested}:{ROOT_IGNORE}").stdout)
    return "root-ignore"


def main() -> None:
    """Resolve the repository validation profile for the supplied event revisions."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("event")
    parser.add_argument("before")
    parser.add_argument("tested")
    args = parser.parse_args()
    try:
        root = Path.cwd()
        profile = cosign_release_profile(root, args.event, args.before, args.tested)
        if profile == "full":
            profile = validation_profile(root, args.event, args.before, args.tested)
    except subprocess.CalledProcessError as error:
        output = (error.stderr or error.stdout or b"").decode(errors="replace").strip()
        parser.exit(1, f"Focused root ignore validation failed: {output or error}\n")
    except (OSError, ValueError) as error:
        parser.exit(1, f"Focused root ignore validation failed: {error}\n")
    print(profile)  # noqa: T201 - Consumed as a job output by Required CI.


if __name__ == "__main__":
    main()
