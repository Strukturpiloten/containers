"""Select and run the focused validation profile from the protected event base."""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT_IGNORE = ".gitignore"
SHA = re.compile(r"[0-9a-f]{40}")
ROOT_IGNORE_EDIT = re.compile(rb":(100644|100755) \1 [0-9a-f]{40} [0-9a-f]{40} M\0\.gitignore\0")


def _git(root: Path, *args: str, stdin: bytes | None = None, check: bool = True) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(  # noqa: S603 - Git receives separate arguments, never a shell.
        ["git", "--no-replace-objects", *args],  # noqa: S607
        cwd=root,
        input=stdin,
        capture_output=True,
        check=check,
    )


def _root_ignore_edit(root: Path, event: str, before: str, tested: str) -> bool:
    if event not in {"pull_request", "merge_group"} or not SHA.fullmatch(before) or not SHA.fullmatch(tested):
        return False
    try:
        if (
            _git(root, "rev-parse", "--is-shallow-repository").stdout.strip() != b"false"
            or _git(root, "rev-parse", "--verify", "HEAD").stdout.strip() != tested.encode()
            or _git(root, "rev-parse", "--verify", f"{before}^{{commit}}").stdout.strip() != before.encode()
        ):
            return False
        if (
            event == "pull_request"
            and _git(root, "rev-parse", "--verify", f"{tested}^1").stdout.strip() != before.encode()
        ):
            return False
        _git(root, "merge-base", "--is-ancestor", before, tested)

        # Compare the complete trees. A pathspec or names-only diff would lose evidence.
        diff = _git(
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
        )
    except (OSError, subprocess.SubprocessError) as error:
        sys.stderr.write(f"Root ignore comparison unavailable ({error}).\n")
        return False
    return ROOT_IGNORE_EDIT.fullmatch(diff.stdout) is not None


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
    if not _root_ignore_edit(root, event, before, tested):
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
        profile = validation_profile(Path.cwd(), args.event, args.before, args.tested)
    except subprocess.CalledProcessError as error:
        output = (error.stderr or error.stdout or b"").decode(errors="replace").strip()
        parser.exit(1, f"Focused root ignore validation failed: {output or error}\n")
    except (OSError, ValueError) as error:
        parser.exit(1, f"Focused root ignore validation failed: {error}\n")
    print(profile)  # noqa: T201 - Consumed as a job output by Required CI.


if __name__ == "__main__":
    main()
