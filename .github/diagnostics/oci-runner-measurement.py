"""One draft-only shadow measurement. The stock install always follows the precheck."""

# ruff: noqa: INP001

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import platform
import re
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
from contextlib import ExitStack, contextmanager, suppress
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterator

REPO = "Strukturpiloten/containers"
REPO_ID = 1275248129
ACTOR_ID = 1497405
BASE = "40c5e2460d3231ddbb0cecd2c495e6978a62bd0b"
BASE_TREE = "9327c696ae6f254ab62df2accd740cd16cfafd94"
GRAPH_COMMIT_COUNT = 3
BRANCH = "TheRealBecks/issue1008-oci-runner-measurement-40c5e246"
WORKFLOW = ".github/workflows/oci-runner-measurement.yml"
PATHS = (
    ".github/diagnostics/oci-runner-measurement.py",
    ".github/workflow-templates/oci-runner-measurement.yml.j2",
    WORKFLOW,
)
RUNNERS = {
    "amd64": ("ubuntu-26.04", "X64", "x86_64", "20261214.36.1"),
    "arm64": ("ubuntu-26.04-arm", "ARM64", "aarch64", "20261213.214.1"),
}
VERSIONS = {"buildah": "1.42.1+ds1-2build1", "podman": "5.7.0+ds2-3build1", "skopeo": "1.21.0~pre1-2build1"}
INSTALL = """set -euo pipefail

sudo apt-get update
sudo apt-get install --yes --no-install-recommends buildah podman skopeo
"""
IMAGE = "localhost/oci-runner-measurement:v1"
MARKER = b"oci-measurement-v1\n"
CONTAINERFILE = b'FROM scratch\nCOPY probe /probe\nUSER 65534:65534\nENTRYPOINT ["/probe"]\n'
FIXTURE_DIGESTS = {
    "amd64": "1e7488acb1e1c3822f2cd4902d823f1930c0d860393167a19c38f75501ae44cf",
    "arm64": "6c23df5952505bb33508b5df57ddf4ff4f8ebac8af738fd8676f389aca936672",
}
RECIPE_DIGEST = "5cce0284ac61dbd5d0c626261210400d1d814a6c6c3e7be54ecbe3692c28efa5"
OCI = "application/vnd.oci.image."
OCI_SCHEMA = 2
ARCHIVE_LIMIT = 4 * 1024 * 1024
TAR_MEMBER_LIMIT = 16
STORE_PATHS = ("build-root", "build-run", "run-root", "run-run", "podman-tmp")
NAMESPACES = ("pid", "mnt", "net")
DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
IDENTITY_SECONDS = 40
FIXTURE_SECONDS = 105
CLEANUP_SECONDS = 45


class MeasurementError(RuntimeError):
    """A check failed. Only fixed labels may be reported."""


def _require(condition: object, label: str) -> None:
    if not condition:
        raise MeasurementError(label)


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _command(label: str, *argv: str, timeout: float = 20, data: bytes | None = None) -> bytes:
    try:
        result = subprocess.run(  # noqa: S603
            argv, input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=False, timeout=timeout
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise MeasurementError(label) from error
    _require(result.returncode == 0, label)
    return result.stdout


def _git(*argv: str) -> bytes:
    return _command("git graph or input unavailable", "git", "--no-replace-objects", *argv, timeout=5)


def _commit(sha: str) -> tuple[str, list[str]]:
    headers = _git("cat-file", "commit", sha).partition(b"\n\n")[0].decode().splitlines()
    return headers[0].removeprefix("tree "), [line[7:] for line in headers if line.startswith("parent ")]


def _input_seal(tested: str) -> str:
    changes = _git("diff", "--no-renames", "--name-status", "-z", BASE, tested)
    _require(changes == b"".join(b"A\0" + path.encode() + b"\0" for path in PATHS), "unexpected diagnostic paths")
    entries = []
    for path in PATHS:
        entry = _git("ls-tree", tested, "--", path).decode()
        _require(re.fullmatch(rf"100644 blob [0-9a-f]{{40}}\t{re.escape(path)}\n", entry), "unexpected input mode")
        blob = _git("show", f"{tested}:{path}")
        _require(not Path(path).is_symlink() and Path(path).read_bytes() == blob, "checkout input differs from blob")
        entries.append(f"100644\t{_digest(blob)}\t{path}\n")
    return _digest("".join(entries).encode())


def _bind(env: dict[str, str], raw_event: bytes) -> dict:
    event = json.loads(raw_event)
    pr = event["pull_request"]
    head, base = pr["head"], pr["base"]
    number = str(event["number"])
    ref = f"refs/pull/{number}/merge"
    run, tested, topic = env["GITHUB_RUN_ID"], env["GITHUB_SHA"], head["sha"]
    _require(
        env["GITHUB_EVENT_NAME"] == "pull_request"
        and env["GITHUB_ACTIONS"] == "true"
        and env["GITHUB_SERVER_URL"] == "https://github.com"
        and env["GITHUB_JOB"] == "measure"
        and event["action"] == "opened"
        and pr["state"] == "open"
        and pr["draft"] is True
        and env["GITHUB_RUN_ATTEMPT"] == "1"
        and all(re.fullmatch(r"[1-9][0-9]*", value) for value in (number, run))
        and str(pr["number"]) == number
        and env["GITHUB_REF"] == ref
        and env["GITHUB_WORKFLOW_REF"] == f"{REPO}/{WORKFLOW}@{ref}"
        and env["GITHUB_WORKFLOW_SHA"] == tested,
        "not the selected draft opening",
    )
    _require(
        env["GITHUB_REPOSITORY"] == REPO
        and env["GITHUB_REPOSITORY_ID"] == str(REPO_ID)
        and all(
            repo["id"] == REPO_ID and repo["full_name"] == REPO
            for repo in (event["repository"], head["repo"], base["repo"])
        )
        and event["repository"]["default_branch"] == "main"
        and env["GITHUB_ACTOR_ID"] == str(ACTOR_ID)
        and event["sender"]["id"] == pr["user"]["id"] == ACTOR_ID
        and env["GITHUB_ACTOR"] == env["GITHUB_TRIGGERING_ACTOR"] == "TheRealBecks"
        and base["ref"] == env["GITHUB_BASE_REF"] == "main"
        and head["ref"] == env["GITHUB_HEAD_REF"] == BRANCH
        and base["sha"] == BASE,
        "repository, owner, branch or base differs",
    )
    ticket = re.fullmatch(
        rf"containers-oci-measurement-v2 {BASE} ([0-9a-f]{{40}}) ([0-9a-f]{{40}}) ([0-9a-f]{{64}})\n?",
        pr["body"] or "",
    )
    _require(
        ticket and ticket[1] == topic and re.fullmatch(r"[0-9a-f]{40}", tested), "missing or crossed opening ticket"
    )
    _require(
        len({BASE, topic, tested}) == GRAPH_COMMIT_COUNT and _git("rev-parse", "HEAD").decode().strip() == tested,
        "wrong checkout",
    )
    _require(_commit(BASE)[0] == BASE_TREE, "wrong signed base tree")
    _require(_commit(topic) == (ticket[2], [BASE]), "topic does not have the approved tree and parent")
    _require(_commit(tested) == (ticket[2], [BASE, topic]), "merge tree or ordered parents differ")
    _require(_input_seal(tested) == ticket[3], "input seal differs")
    return {
        "repository": REPO,
        "repositoryId": REPO_ID,
        "actorId": ACTOR_ID,
        "pr": number,
        "run": run,
        "attempt": 1,
        "base": BASE,
        "head": topic,
        "tested": tested,
        "tree": ticket[2],
        "inputSeal": ticket[3],
        "eventSha256": _digest(raw_event),
    }


def _runner(env: dict[str, str]) -> dict:
    arch = env["EXPECTED_ARCH"]
    label, runner_arch, machine, previous_image = RUNNERS[arch]
    _require(
        (env["RUNNER_LABEL"], env["RUNNER_ARCH"], platform.machine()) == (label, runner_arch, machine)
        and env["RUNNER_ENVIRONMENT"] == "github-hosted"
        and env["RUNNER_OS"] == platform.system() == "Linux"
        and os.geteuid() != 0
        and _command("host architecture unavailable", "/usr/bin/dpkg", "--print-architecture").decode().strip() == arch,
        "unexpected native runner",
    )
    release = platform.freedesktop_os_release()
    _require((release["ID"], release["VERSION_ID"]) == ("ubuntu", "26.04"), "unexpected runner OS release")
    image = env.get("ImageVersion", "")
    return {
        "arch": arch,
        "label": label,
        "os": "ubuntu-26.04",
        "machine": machine,
        "imageVersion": image if re.fullmatch(r"[0-9]{8}(?:\.[0-9]+){2}", image) else None,
        "matchesRetainedImage": image == previous_image,
    }


def _identify(arch: str) -> dict:
    records = {}
    invoke = partial(_bounded, time.monotonic() + IDENTITY_SECONDS)
    for name in VERSIONS:
        start = time.monotonic()
        expected = f"/usr/bin/{name}"
        record: dict = {}
        try:
            for role, prefix in (("user", ()), ("sudo", ("sudo", "-n"))):
                dpkg = (*prefix, "/usr/bin/dpkg-query", "--admindir=/var/lib/dpkg")
                fields = (
                    invoke(
                        "package missing", *dpkg, "-W", "-f=${db:Status-Status}\t${Architecture}\t${Version}\n", name
                    )
                    .decode()
                    .strip()
                    .split("\t")
                )
                status, package_arch, version = fields
                _require(status == "installed" and package_arch == arch, "package status or architecture differs")
                _require(re.fullmatch(r"[0-9A-Za-z.+:~_-]{1,100}", version), "invalid package version")
                owner = invoke("package ownership unavailable", *dpkg, "-S", expected).decode().strip()
                _require(owner in {f"{name}: {expected}", f"{name}:{arch}: {expected}"}, "package ownership differs")
                shell = ("/bin/sh", "-c", 'command -v "$1"', "sh", name)
                resolved = invoke("executable missing", *prefix, *shell).decode().strip()
                _require(
                    resolved == expected and Path(expected).resolve(strict=True) == Path(expected),
                    "executable resolution differs",
                )
                result = invoke("executable hash unavailable", *prefix, "/usr/bin/sha256sum", "--", resolved)
                value = result.decode().split()[0]
                _require(re.fullmatch(r"[0-9a-f]{64}", value), "malformed executable hash")
                record[role] = {
                    "path": resolved,
                    "sha256": value,
                    "version": version,
                    "owner": owner,
                    "arch": package_arch,
                }
            _require(record["user"] == record["sudo"], "sudo and job-user tool identity differs")
        except (MeasurementError, OSError, ValueError, IndexError) as error:
            record["failure"] = (
                str(error) if isinstance(error, MeasurementError) else "invalid package or executable record"
            )
        record["seconds"] = round(time.monotonic() - start, 6)
        records[name] = record
    return records


def _executable(arch: str) -> bytes:
    """Assemble a fixed ELF with Linux write(1, marker, length) and exit(0) syscalls."""
    _require(arch in FIXTURE_DIGESTS, "unsupported fixture architecture")
    if arch == "amd64":
        machine = 62
        # eax=write, edi=1, rsi=RIP+16, edx=length; eax=exit, edi=0.
        code = bytes.fromhex("b801000000bf01000000488d3510000000ba") + struct.pack("<I", len(MARKER))
        code += bytes.fromhex("0f05b83c00000031ff0f05")
    else:
        machine = 183
        # x0=1, x1=PC+28, x2=length, x8=write; x0=0, x8=exit.
        code = struct.pack(
            "<8I",
            0xD2800020,
            0x100000E1,
            0xD2800002 | (len(MARKER) << 5),
            0xD2800808,
            0xD4000001,
            0xD2800000,
            0xD2800BA8,
            0xD4000001,
        )
    length = 120 + len(code) + len(MARKER)
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    header = struct.pack("<16sHHIQQQIHHHHHH", ident, 2, machine, 1, 0x400078, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    load = struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, length, length, 65536)
    fixture = header + load + code + MARKER
    _require(_digest(fixture) == FIXTURE_DIGESTS[arch], "fixture input digest differs")
    return fixture


def _seconds_since(start: float) -> float:
    return round(time.monotonic() - start, 6)


def _bounded(deadline: float, label: str, *argv: str, timeout: float = 20, data: bytes | None = None) -> bytes:
    remaining = deadline - time.monotonic()
    _require(remaining > 0, label)
    return _command(label, *argv, timeout=min(remaining, timeout), data=data)


def _measured(
    times: dict, deadline: float, label: str, *argv: str, timeout: float = 20, data: bytes | None = None
) -> bytes:
    start = time.monotonic()
    try:
        return _bounded(deadline, label, *argv, timeout=timeout, data=data)
    finally:
        times[label] = _seconds_since(start)


def _directory_identity(entry: os.stat_result) -> list[int]:
    _require(stat.S_ISDIR(entry.st_mode), "isolated directory is not a real directory")
    return [entry.st_dev, entry.st_ino, entry.st_uid]


def _dir_stamp(path: Path) -> list[int]:
    return _directory_identity(path.lstat())


def _check_paths(stamps: dict[str, list[int]]) -> None:
    for path, expected in stamps.items():
        _require(_dir_stamp(Path(path)) == expected, "isolated directory identity differs")


@contextmanager
def _open_scratch(state: Path, stamps: dict[str, list[int]]) -> Iterator[tuple[int, int]]:
    with ExitStack() as opened:
        parent = None
        for path in (*reversed(state.parents), state):
            directory = os.open(path.name or path.anchor, DIRECTORY_FLAGS, dir_fd=parent)
            opened.callback(os.close, directory)
            _require(_directory_identity(os.fstat(directory)) == stamps[str(path)], "opened scratch identity differs")
            if path == state:
                break
            parent = directory
        _require(parent is not None, "scratch has no opened parent")
        yield parent, directory


def _check_bound_name(parent: int, name: str, directory: int) -> None:
    expected = os.fstat(directory)
    current = os.stat(name, dir_fd=parent, follow_symlinks=False)
    _require(
        expected.st_nlink > 0 and _directory_identity(current) == _directory_identity(expected),
        "scratch entry no longer names the opened directory",
    )


def _mount_id(directory: int) -> str:
    info = (Path("/proc/self/fdinfo") / str(directory)).read_text(encoding="ascii")
    match = re.search(r"(?m)^mnt_id:\s*([0-9]+)$", info)
    _require(match is not None, "opened directory mount identity unavailable")
    return match[1]


def _remove_empty_directory(parent: int, name: str, directory: int) -> None:
    _check_bound_name(parent, name, directory)
    os.rmdir(name, dir_fd=parent)
    # rmdir resolves a name even with dir_fd. Check the original object, then the entry.
    _require(os.fstat(directory).st_nlink == 0, "opened directory was not removed")
    try:
        os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return
    message = "scratch entry reappeared during removal"
    raise MeasurementError(message)


def _empty_open_directory(directory: int, mount_id: str, deadline: float) -> None:
    for name in os.listdir(directory):
        _require(time.monotonic() < deadline, "isolated deletion exceeded its deadline")
        entry = os.stat(name, dir_fd=directory, follow_symlinks=False)
        if not stat.S_ISDIR(entry.st_mode):
            os.unlink(name, dir_fd=directory)
            continue
        child = os.open(name, DIRECTORY_FLAGS, dir_fd=directory)
        try:
            _require(
                _directory_identity(os.fstat(child)) == _directory_identity(entry), "opened child identity differs"
            )
            _require(_mount_id(child) == mount_id, "isolated deletion would cross a mount")
            _check_bound_name(directory, name, child)
            _empty_open_directory(child, mount_id, deadline)
            _remove_empty_directory(directory, name, child)
        finally:
            os.close(child)


def _scratch_identity(state: Path, parent: int, directory: int) -> dict:
    return {
        "name": state.name,
        "parent": _directory_identity(os.fstat(parent)),
        "directory": _directory_identity(os.fstat(directory)),
    }


def _mount_audit(state: Path, deadline: float) -> None:
    mounts = _bounded(
        deadline, "mount audit failed", "/usr/bin/findmnt", "--kernel", "--raw", "--noheadings", "--output", "TARGET"
    )
    target = os.fsencode(state)
    _require(
        not any(line == target or line.startswith(target + b"/") for line in mounts.splitlines()),
        "isolated mount remains",
    )


def _settle_processes(deadline: float) -> None:
    _require(os.getpid() == 1, "process audit is outside the private PID namespace")
    while time.monotonic() < deadline:
        with suppress(ChildProcessError):
            while os.waitpid(-1, os.WNOHANG)[0]:
                pass
        if {path.name for path in Path("/proc").iterdir() if path.name.isdecimal()} == {"1"}:
            return
        time.sleep(0.05)
    message = "isolated processes remain"
    raise MeasurementError(message)


def _remove_stores(stamps: dict, deadline: float, buildah: tuple[str, ...], podman: tuple[str, ...]) -> None:
    def invoke(label: str, *argv: str) -> bytes:
        _check_paths(stamps)
        return _bounded(deadline, label, *argv, timeout=6)

    if podman:
        invoke("isolated Podman container removal failed", *podman, "rm", "--all", "--force")
        invoke("isolated Podman unmount failed", *podman, "unmount", "--all")
        _require(
            not invoke("isolated Podman container audit failed", *podman, "ps", "--all", "--quiet").strip(),
            "isolated Podman container remains",
        )
    if buildah:
        invoke("isolated Buildah container removal failed", *buildah, "rm", "--all")
        _require(
            not invoke("isolated Buildah container audit failed", *buildah, "containers", "--quiet").strip(),
            "isolated Buildah container remains",
        )


def _finish_fixture(state: Path, stamps: dict, buildah: tuple[str, ...], podman: tuple[str, ...]) -> dict:
    deadline = time.monotonic() + CLEANUP_SECONDS
    with _open_scratch(state, stamps) as (parent, directory):
        _check_bound_name(parent, state.name, directory)
        mount_id = _mount_id(directory)
        _require(mount_id == _mount_id(parent), "scratch directory is mounted separately")
        _remove_stores(stamps, deadline - 10, buildah, podman)
        _settle_processes(deadline - 4)
        _check_paths(stamps)
        _mount_audit(state, deadline - 2)
        _check_paths(stamps)
        _check_bound_name(parent, state.name, directory)
        _empty_open_directory(directory, mount_id, deadline)
        _mount_audit(state, deadline)
        _check_paths({str(path): stamps[str(path)] for path in state.parents})
        _check_bound_name(parent, state.name, directory)
        _require(not os.listdir(directory), "opened scratch directory is not empty")  # noqa: PTH208 - use the held fd
        # Leave the top-level name for the original job user to remove after namespace exit.
        return _scratch_identity(state, parent, directory)


def _tar_members(data: bytes, directories: set[str]) -> dict[str, bytes]:
    members: dict[str, bytes] = {}
    names = set()
    _require(len(data) <= ARCHIVE_LIMIT, "OCI tar exceeds fixture limit")
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        for member in archive:
            name = member.name.removeprefix("./")
            _require(name not in names and len(names) < TAR_MEMBER_LIMIT, "duplicate or excessive OCI tar entries")
            names.add(name)
            if member.isdir() and name in directories:
                continue
            _require(
                member.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and 0 <= member.size <= ARCHIVE_LIMIT,
                "unexpected OCI tar member",
            )
            source = archive.extractfile(member)
            _require(source is not None, "unreadable OCI tar member")
            with source:
                members[name] = source.read()
        trailing = data[archive.offset :]
        _require(len(trailing) >= 2 * tarfile.BLOCKSIZE and not any(trailing), "OCI tar framing differs")
    return members


def _blob(files: dict, descriptor: dict, media_type: str) -> bytes:
    digest = descriptor["digest"]
    size = descriptor["size"]
    _require(
        descriptor["mediaType"] == media_type
        and re.fullmatch(r"sha256:[0-9a-f]{64}", digest)
        and type(size) is int
        and 0 <= size <= ARCHIVE_LIMIT
        and not {"urls", "data"} & descriptor.keys(),
        "unexpected OCI descriptor",
    )
    payload = files.pop(f"blobs/sha256/{digest[7:]}", None)
    _require(
        payload is not None and len(payload) == size and _digest(payload) == digest[7:],
        "OCI blob size or digest differs",
    )
    return payload


def _verify_archive(path: Path, arch: str, fixture: bytes, transport_manifest: bytes) -> tuple[dict, bytes]:
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as archive:
        info = os.fstat(archive.fileno())
        _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "OCI archive is not an owned regular file")
        data = archive.read(ARCHIVE_LIMIT + 1)
    files = _tar_members(data, {"", ".", "blobs", "blobs/sha256"})
    _require(json.loads(files.pop("oci-layout")) == {"imageLayoutVersion": "1.0.0"}, "unexpected OCI layout version")
    index = json.loads(files.pop("index.json"))
    _require(
        index["schemaVersion"] == OCI_SCHEMA and index.get("mediaType", OCI + "index.v1+json") == OCI + "index.v1+json",
        "unexpected OCI index type",
    )
    (descriptor,) = index["manifests"]
    _require(
        "platform" not in descriptor or _platform_matches(descriptor["platform"], arch), "OCI index platform differs"
    )
    raw = _blob(files, descriptor, OCI + "manifest.v1+json")
    _require(raw == transport_manifest, "local transport resolved different manifest bytes")
    manifest = json.loads(raw)
    _require(
        manifest["schemaVersion"] == OCI_SCHEMA
        and manifest.get("mediaType", OCI + "manifest.v1+json") == OCI + "manifest.v1+json",
        "unexpected OCI manifest type",
    )
    config = json.loads(_blob(files, manifest["config"], OCI + "config.v1+json"))
    _require(
        _platform_matches(config, arch)
        and config["config"]["Entrypoint"] == ["/probe"]
        and config["config"]["User"] == "65534:65534",
        "OCI config platform or fixture entry differs",
    )
    (layer,) = manifest["layers"]
    layer_type = layer["mediaType"]
    _require(layer_type in {OCI + "layer.v1.tar", OCI + "layer.v1.tar+gzip"}, "unexpected fixture layer type")
    layer_bytes = _blob(files, layer, layer_type)
    if layer_type.endswith("+gzip"):
        with gzip.GzipFile(fileobj=io.BytesIO(layer_bytes)) as compressed:
            layer_bytes = compressed.read(ARCHIVE_LIMIT + 1)
    _require(
        not files
        and config["rootfs"] == {"type": "layers", "diff_ids": ["sha256:" + _digest(layer_bytes)]}
        and _tar_members(layer_bytes, {"", "."}) == {"probe": fixture},
        "OCI layer or fixture bytes differ",
    )
    return {"manifest": descriptor["digest"], "config": manifest["config"]["digest"], "layer": layer["digest"]}, data


def _platform_matches(platform_data: dict, arch: str) -> bool:
    variants = {None, "v8"} if arch == "arm64" else {None}
    return (platform_data["os"], platform_data["architecture"]) == ("linux", arch) and platform_data.get(
        "variant"
    ) in variants


def _load_and_run(
    podman: tuple[str, ...], state: Path, arch: str, verified: tuple[str, bytes], invoke: partial
) -> None:
    config_id, archive = verified
    invoke("load", *podman, "load", timeout=40, data=archive)
    seen = invoke("inspect-loaded", *podman, "image", "inspect", "--format", "{{.Id}} {{.Architecture}}", config_id)
    loaded_id, loaded_arch = seen.decode().split()
    _require(
        (loaded_id.removeprefix("sha256:"), loaded_arch) == (config_id, arch),
        "loaded OCI config or architecture differs",
    )
    output = invoke(
        "run",
        *podman,
        "run",
        "--name",
        "probe",
        "--pull=never",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--cgroups=disabled",
        "--no-hosts",
        "--log-driver=k8s-file",
        "--hooks-dir",
        str(state / "hooks"),
        config_id,
        timeout=35,
    )
    _require(output == MARKER, "native fixture output differs")


def _setup_fixture(state: Path, fixture: bytes, uid: int, gid: int) -> None:
    for directory in (*STORE_PATHS, "context", "home", "tmp", "runtime", "hooks", "user-home", "user-tmp"):
        (state / directory).mkdir(mode=0o700)
    for directory in ("user-home", "user-tmp"):
        os.chown(state / directory, uid, gid)
    (state / "containers.conf").write_text(
        '[engine]\nlock_type = "file"\nevents_logger = "none"\ncgroup_manager = "cgroupfs"\n', encoding="ascii"
    )
    (state / "storage.conf").write_text(
        f'[storage]\ndriver = "vfs"\ngraphroot = "{state}/build-root"\nrunroot = "{state}/build-run"\n',
        encoding="ascii",
    )
    (state / "context/Containerfile").write_bytes(CONTAINERFILE)
    (state / "context/probe").write_bytes(fixture)
    (state / "context/probe").chmod(0o755)


def _caller_prefix(uid: int, gid: int, groups: list[int]) -> tuple[str, ...]:
    _require(uid > 0 and gid >= 0 and all(group >= 0 for group in groups), "invalid job user identity")
    groups_arg = ("--groups", ",".join(map(str, groups))) if groups else ("--clear-groups",)
    return (
        "/usr/bin/setpriv",
        "--reuid",
        str(uid),
        "--regid",
        str(gid),
        *groups_arg,
        "--no-new-privs",
        "--inh-caps=-all",
        "--ambient-caps=-all",
        "--bounding-set=-all",
        "--",
    )


def _namespace_ids() -> list[int]:
    return [(Path("/proc/self/ns") / name).stat().st_ino for name in NAMESPACES]


def _fixture_commands(state: Path, caller: list) -> tuple[tuple, tuple, tuple, tuple]:
    env = (
        "/usr/bin/env",
        "-i",
        "PATH=/usr/bin:/bin",
        f"CONTAINERS_CONF={state}/containers.conf",
        f"CONTAINERS_STORAGE_CONF={state}/storage.conf",
    )
    root = (*env, f"HOME={state}/home", f"TMPDIR={state / 'tmp'}", f"XDG_RUNTIME_DIR={state}/runtime")
    buildah = (*root, "/usr/bin/buildah", "--root", f"{state}/build-root", "--runroot", f"{state}/build-run")
    podman = (
        *root,
        "/usr/bin/podman",
        "--root",
        f"{state}/run-root",
        "--runroot",
        f"{state}/run-run",
        "--tmpdir",
        f"{state}/podman-tmp",
    )
    user = (*_caller_prefix(*caller), *env, f"HOME={state}/user-home", f"TMPDIR={state}/user-tmp")
    return buildah, podman, (*root, "/usr/bin/skopeo"), user


def _verify_transfers(
    state: Path, target: tuple[str, bytes], skopeo: tuple[tuple, tuple], times: dict, deadline: float
) -> tuple[dict, bytes]:
    arch, fixture = target
    root_skopeo, user_skopeo = skopeo
    invoke = partial(_measured, times, deadline)
    built, copied = state / "build.oci.tar", state / "copy.oci.tar"
    src, dest = f"oci-archive:{built}:{IMAGE}", f"oci-archive:{copied}:{IMAGE}"
    initial = invoke("inspect-source", *root_skopeo, "inspect", "--raw", src)
    start = time.monotonic()
    source, _ = _verify_archive(built, arch, fixture, initial)
    times["verify-source"] = _seconds_since(start)
    invoke("copy", *user_skopeo, "copy", "--preserve-digests", src, dest, timeout=40)
    final = invoke("inspect-copy", *user_skopeo, "inspect", "--raw", dest)
    start = time.monotonic()
    copy, verified_archive = _verify_archive(copied, arch, fixture, final)
    times["verify-copy"] = _seconds_since(start)
    _require(source == copy, "local OCI transport content differs")
    return source, verified_archive


def _fixture_worker(state: Path, arch: str, paths: dict, caller: list, host_namespaces: list[int]) -> dict:
    start = time.monotonic()
    _require(
        os.geteuid() == 0
        and os.getpid() == 1
        and all(actual != host for actual, host in zip(_namespace_ids(), host_namespaces, strict=True)),
        "fixture namespaces were not established",
    )
    _require(
        set(paths) == {str(path) for path in (state, *state.parents)} and paths[str(state)][2] == caller[0],
        "scratch identity is incomplete",
    )
    _check_paths(paths)
    _mount_audit(state, start + FIXTURE_SECONDS)
    fixture = _executable(arch)
    _require(_digest(CONTAINERFILE) == RECIPE_DIGEST, "recipe input digest differs")
    times: dict = {}
    receipt: dict = {
        "outcome": "failed",
        "fixtureSha256": _digest(fixture),
        "recipeSha256": RECIPE_DIGEST,
        "seconds": times,
    }
    invoke = partial(_measured, times, start + FIXTURE_SECONDS)
    _setup_fixture(state, fixture, *caller[:2])
    paths.update({str(state / name): _dir_stamp(state / name) for name in STORE_PATHS})
    buildah, podman, root_skopeo, user = _fixture_commands(state, caller)
    used_buildah = used_podman = False
    try:
        actual = invoke(
            "verify-job-user",
            *user,
            "/usr/bin/python3",
            "-I",
            "-c",
            "import json,os; print(json.dumps([os.geteuid(), os.getegid(), os.getgroups()]))",
        )
        _require(json.loads(actual) == caller, "fixture job-user identity differs")
        times["setup"] = _seconds_since(start)
        used_buildah = True
        invoke(
            "build",
            *buildah,
            "bud",
            "--pull=never",
            "--network=none",
            "--no-cache",
            "--layers=false",
            "--timestamp=0",
            "-t",
            IMAGE,
            str(state / "context"),
            timeout=40,
        )
        archive = state / "build.oci.tar"
        invoke("archive", *buildah, "push", "--format", "oci", IMAGE, f"oci-archive:{archive}:{IMAGE}", timeout=40)
        with os.fdopen(os.open(archive, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as handle:
            entry = os.fstat(handle.fileno())
            _require(
                stat.S_ISREG(entry.st_mode) and entry.st_uid == 0 and entry.st_nlink == 1,
                "unexpected export file identity",
            )
            os.fchmod(handle.fileno(), 0o644)
        skopeo = (root_skopeo, (*user, "/usr/bin/skopeo"))
        descriptors, verified_archive = _verify_transfers(
            state, (arch, fixture), skopeo, times, start + FIXTURE_SECONDS
        )
        receipt["descriptors"] = descriptors
        used_podman = True
        _load_and_run(podman, state, arch, (descriptors["config"][7:], verified_archive), invoke)
        receipt["outcome"] = "passed"
    except (MeasurementError, OSError, ValueError, TypeError, KeyError, tarfile.TarError, EOFError) as error:
        receipt["failure"] = str(error) if isinstance(error, MeasurementError) else "invalid fixture or OCI response"
    finally:
        cleanup = time.monotonic()
        receipt["namespaceCleanup"] = _finish_fixture(
            state, paths, buildah if used_buildah else (), podman if used_podman else ()
        )
        times["cleanup"] = _seconds_since(cleanup)
    return receipt


def _namespace_fixture(arch: str, state: Path, paths: dict) -> dict:
    arguments = json.dumps([str(state), arch, paths, [os.geteuid(), os.getegid(), os.getgroups()], _namespace_ids()])
    return json.loads(
        _command(
            "private fixture did not settle with a receipt",
            "sudo",
            "-n",
            "/usr/bin/timeout",
            "--kill-after=5",
            str(FIXTURE_SECONDS + CLEANUP_SECONDS + 4),
            "/usr/bin/unshare",
            "--pid",
            "--mount",
            "--mount-proc",
            "--propagation",
            "private",
            "--net",
            "--fork",
            "--kill-child=SIGKILL",
            "--",
            "/usr/bin/env",
            "-i",
            "PATH=/usr/bin:/bin",
            "/usr/bin/python3",
            "-I",
            str(Path(__file__).resolve()),
            "--fixture",
            arguments,
            timeout=FIXTURE_SECONDS + CLEANUP_SECONDS + 12,
        )
    )


def _exercise(arch: str, runner_temp: Path) -> dict:
    start = time.monotonic()
    # findmnt --raw escapes unsafe bytes. Audit only paths with a literal-safe alphabet.
    _require(
        runner_temp.is_absolute()
        and runner_temp.resolve(strict=True) == runner_temp
        and re.fullmatch(r"/[A-Za-z0-9_./-]+", str(runner_temp))
        and runner_temp.stat().st_uid == os.geteuid(),
        "unexpected runner temporary directory",
    )
    state = Path(tempfile.mkdtemp(prefix="oci-measurement.", dir=runner_temp))
    try:
        ancestors = {str(path): _dir_stamp(path) for path in state.parents}
        paths = {**ancestors, str(state): _dir_stamp(state)}
        with _open_scratch(state, paths) as (parent, directory):
            expected = _scratch_identity(state, parent, directory)
            _mount_audit(state, time.monotonic() + 5)
            _check_bound_name(parent, state.name, directory)
            receipt = _namespace_fixture(arch, state, paths)
            _require(receipt.pop("namespaceCleanup") == expected, "private cleanup receipt has a different identity")
            _check_paths(ancestors)
            _mount_audit(state, time.monotonic() + 5)
            _remove_empty_directory(parent, state.name, directory)
            _check_paths(ancestors)
            _mount_audit(state, time.monotonic() + 5)
            _require(not os.path.lexists(state), "scratch entry reappeared after removal")
    except (MeasurementError, OSError, ValueError, TypeError, KeyError) as error:
        _emit({"cleanup": "unverified", "isolatedPath": str(state)})
        message = "isolated cleanup or namespace settlement could not be verified"
        raise MeasurementError(message) from error
    return {**receipt, "cleanup": "verified", "cleanupIdentity": expected, "elapsedSeconds": _seconds_since(start)}


def _phase(arch: str, runner_temp: Path) -> dict:
    start = time.monotonic()
    tools = _identify(arch)
    identity_seconds = _seconds_since(start)
    behavior = {"outcome": "ineligible"}
    if all("failure" not in tool for tool in tools.values()):
        behavior = _exercise(arch, runner_temp)
    return {
        "tools": tools,
        "identitySeconds": identity_seconds,
        "behavior": behavior,
        "elapsedSeconds": _seconds_since(start),
    }


def _concordant(arch: str, before: dict, after: dict) -> bool:
    for phase in (before, after):
        behavior = phase["behavior"]
        if (
            behavior.get("outcome"),
            behavior.get("cleanup"),
            behavior.get("fixtureSha256"),
            behavior.get("recipeSha256"),
        ) != ("passed", "verified", FIXTURE_DIGESTS[arch], RECIPE_DIGEST):
            return False
    for tool, version in VERSIONS.items():
        previous, current = before["tools"][tool], after["tools"][tool]
        if "failure" in previous or "failure" in current or previous["user"]["version"] != version:
            return False
        if not (previous["user"] == previous["sudo"] == current["user"] == current["sudo"]):
            return False
    return True


def _emit(receipt: dict) -> None:
    sys.stdout.write(json.dumps(receipt, sort_keys=True) + "\n")
    sys.stdout.flush()


def _main() -> int:
    start = time.monotonic()
    env = dict(os.environ)
    binding = _bind(env, Path(env["GITHUB_EVENT_PATH"]).read_bytes())
    host = _runner(env)
    arch, scratch = host["arch"], Path(env["RUNNER_TEMP"])
    _emit({"binding": binding, "runner": host, "bindingSeconds": _seconds_since(start)})
    try:
        before = _phase(arch, scratch)
        _emit({"phase": "before", **before})
    finally:
        install = time.monotonic()
        apt: dict = {"phase": "stock-install", "passed": False, "coldBaseline": False}
        try:
            output = _command("stock OCI install failed", "bash", "--noprofile", "--norc", "-c", INSTALL, timeout=240)
            apt["passed"] = True
            counts = re.search(rb"(?m)^([0-9]+) upgraded, ([0-9]+) newly installed, ([0-9]+) to remove", output)
            if counts:
                apt.update(upgraded=int(counts[1]), installed=int(counts[2]), removed=int(counts[3]))
        finally:
            _emit({**apt, "seconds": _seconds_since(install)})
    after = _phase(arch, scratch)
    _emit({"phase": "after", **after})
    _emit(
        {
            "shadowConcordant": host["matchesRetainedImage"] and _concordant(arch, before, after),
            "eligibleForInstallSkip": False,
            "installSkipped": False,
        }
    )
    return int(after["behavior"]["outcome"] != "passed")


if __name__ == "__main__":
    try:
        match sys.argv[1:]:
            case ["--fixture", arguments]:
                state_path, architecture, stamps, user_ids, namespaces = json.loads(arguments)
                _emit(_fixture_worker(Path(state_path), architecture, stamps, user_ids, namespaces))
                raise SystemExit(0)
        raise SystemExit(_main())
    except MeasurementError as error:
        sys.exit(f"OCI measurement stopped: {error}")
    except (KeyError, OSError, TypeError, ValueError, IndexError) as error:
        message = "OCI measurement stopped: missing or invalid event, runner or fixture input"
        raise SystemExit(message) from error
