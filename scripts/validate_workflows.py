"""Install the pinned workflow linters and run the required workflow check."""

# ruff: noqa: EM102, TRY003

from __future__ import annotations

import argparse
import hashlib
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

from scripts.workflow_config import CONFIG

ROOT = Path(__file__).resolve().parents[1]
LOCK_PATH = Path(".github/actions/validate-workflows/tools.lock")
LINUX_ARCHITECTURES = {"x86_64": "amd64", "aarch64": "arm64"}
TOOLS = ("shellcheck", "actionlint")
LOCK_ENTRY = re.compile(r"(actionlint|shellcheck) (amd64|arm64) (v[0-9]+\.[0-9]+\.[0-9]+) ([a-f0-9]{64})")
type Pins = dict[tuple[str, str], tuple[str, str]]


def load_pins(lock: Path, actionlint_version: str, caller_version: str | None = None) -> Pins:
    """Require one digest per asset and bind the lock to the canonical tool versions."""
    if caller_version is not None and caller_version != actionlint_version:
        raise ValueError(
            f"Caller actionlint version {caller_version!r} differs from automation.yml ({actionlint_version})."
        )
    pins: Pins = {}
    for line in lock.read_text().splitlines():
        if not line or line.startswith("#"):
            continue
        match = LOCK_ENTRY.fullmatch(line)
        if match is None:
            raise ValueError(f"Invalid workflow linter entry in {lock.name}.")
        tool, arch, release, digest = match.groups()
        if (tool, arch) in pins:
            raise ValueError(f"Duplicate {tool} {arch} entry in {lock.name}.")
        pins[tool, arch] = release, digest
    if pins.keys() != {(tool, arch) for tool in TOOLS for arch in LINUX_ARCHITECTURES.values()}:
        raise ValueError(f"{lock.name} must pin both AMD64 and ARM64 archives for each linter.")
    if any(pins["actionlint", arch][0] != f"v{actionlint_version}" for arch in LINUX_ARCHITECTURES.values()):
        raise ValueError(
            f"actionlint archive releases in {lock.name} differ from automation.yml ({actionlint_version})."
        )
    if pins["shellcheck", "amd64"][0] != pins["shellcheck", "arm64"][0]:
        raise ValueError(f"ShellCheck archive releases in {lock.name} must match.")
    return pins


def _asset(tool: str, machine: str, arch: str, release: str) -> tuple[str, str, str]:
    if tool == "actionlint":
        version = release.removeprefix("v")
        return "rhysd/actionlint", f"actionlint_{version}_linux_{arch}.tar.gz", "actionlint"
    return "koalaman/shellcheck", f"shellcheck-{release}.linux.{machine}.tar.xz", f"shellcheck-{release}/shellcheck"


def _download(url: str, destination: Path) -> None:
    subprocess.run(  # noqa: S603 - Fixed GitHub repository and validated release tag.
        [  # noqa: S607 - Use the caller's HTTPS client.
            "curl",
            "--disable",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--fail",
            "--location",
            "--silent",
            "--show-error",
            "--retry",
            "3",
            "--retry-all-errors",
            "--connect-timeout",
            "10",
            "--max-time",
            "120",
            "--output",
            str(destination),
            url,
        ],
        check=True,
    )


def _extract(archive: Path, expected_digest: str, member_name: str, binary: Path) -> None:
    with archive.open("rb") as source:
        if hashlib.file_digest(source, "sha256").hexdigest() != expected_digest:
            raise ValueError(f"SHA-256 mismatch for {archive.name}.")
        source.seek(0)
        with tarfile.open(fileobj=source, mode="r:*") as contents:
            members = [member for member in contents.getmembers() if member.name == member_name]
            if len(members) != 1 or not members[0].isfile() or not members[0].size:
                raise ValueError(f"{archive.name} must contain one regular, nonempty {member_name}.")
            extracted = contents.extractfile(members[0])
            if extracted is None:
                raise ValueError(f"Could not read {member_name} from {archive.name}.")
            with extracted, binary.open("xb") as output:
                shutil.copyfileobj(extracted, output)
    binary.chmod(0o755)


def install(directory: Path, archives: Path | None, machine: str, pins: Pins, *, native_only: bool = False) -> None:
    """Verify the supported release archives and retain the native install sources."""
    directory.mkdir(parents=True, exist_ok=True)
    native_arch = LINUX_ARCHITECTURES[machine]
    with tempfile.TemporaryDirectory(prefix="workflow-tools-", dir=directory) as staging:
        scratch = Path(staging)
        machines = (machine,) if native_only else tuple(LINUX_ARCHITECTURES)
        for target in machines:
            arch = LINUX_ARCHITECTURES[target]
            prepared = scratch / arch
            prepared.mkdir()
            for tool in reversed(TOOLS):
                release, digest = pins[tool, arch]
                repository, filename, member = _asset(tool, target, arch, release)
                archive = prepared / filename
                if archives is None:
                    _download(f"https://github.com/{repository}/releases/download/{release}/{filename}", archive)
                else:
                    shutil.copyfile(archives / filename, archive)
                _extract(archive, digest, member, prepared / tool)
                print(f"Verified {repository} {release} {filename} sha256:{digest}", flush=True)  # noqa: T201
        for asset in (scratch / native_arch).iterdir():
            asset.replace(directory / asset.name)


def _sha256(path: Path) -> str:
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def check(directory: Path, machine: str, pins: Pins) -> int:
    """Verify the installation and run only private copies from the pinned archives."""
    arch = LINUX_ARCHITECTURES[machine]
    env = os.environ.copy()
    env.pop("SHELLCHECK_OPTS", None)
    with tempfile.TemporaryDirectory(prefix="workflow-check-") as staging:
        scratch = Path(staging)
        for tool in TOOLS:
            binary = directory / tool
            release, digest = pins[tool, arch]
            if not binary.is_file() or not os.access(binary, os.X_OK):
                raise ValueError(
                    f"Required {tool} {release} is missing or not executable at {binary}. Run install first."
                )
            _, filename, member = _asset(tool, machine, arch, release)
            archive = scratch / filename
            # Hash and extract the same private snapshot, then execute only its verified copy.
            shutil.copyfile(directory / filename, archive)
            verified = scratch / tool
            _extract(archive, digest, member, verified)
            if _sha256(binary) != _sha256(verified):
                raise ValueError(f"Installed {tool} {release} differs from its pinned archive. Run install first.")
            print(f"Using verified {tool} {release} ({arch})", flush=True)  # noqa: T201
        return subprocess.run(  # noqa: S603 - Fixed validator arguments and no shell.
            [scratch / "actionlint", "-color", "-shellcheck", scratch / "shellcheck"],
            cwd=ROOT,
            env=env,
            check=False,
        ).returncode


def main() -> int:
    """Run the same installer and workflow validation locally and in Actions."""
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    install_parser = commands.add_parser("install", help="install the required release archives")
    install_parser.add_argument("directory", type=Path)
    install_parser.add_argument("--archives", type=Path, help="use retained archives from this directory offline")
    install_parser.add_argument("--native-only", action="store_true", help="verify only the native offline archives")
    commands.add_parser("check", help="run the required workflow validation").add_argument("directory", type=Path)
    args = parser.parse_args()
    machine = platform.machine()
    if platform.system() != "Linux" or machine not in LINUX_ARCHITECTURES:
        parser.error("workflow validation supports Linux x86_64 and aarch64")
    directory = args.directory.absolute()
    try:
        pins = load_pins(ROOT / LOCK_PATH, CONFIG["ACTIONLINT_VERSION"], os.environ.get("ACTIONLINT_VERSION"))
        if args.command == "check":
            return check(directory, machine, pins)
        if args.native_only and args.archives is None:
            parser.error("--native-only requires --archives")
        install(directory, args.archives, machine, pins, native_only=args.native_only)
    except (OSError, ValueError, tarfile.TarError, subprocess.CalledProcessError) as error:
        sys.stderr.write(f"Workflow validation: {error}\n")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
