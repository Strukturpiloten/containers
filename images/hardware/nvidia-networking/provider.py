"""NVIDIA Networking provider for the Hardware OS firmware runner."""

# Standalone entry point. Refusal messages form part of the JSON diagnostics.
# ruff: noqa: INP001, EM101, EM102, TRY003

from __future__ import annotations

import argparse
import base64
import contextlib
import fcntl
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator

SCHEMA = "strukturbo.firmware-provider/v1"
CATALOG_SCHEMA = "strukturbo.firmware-catalog/v1"
NAME = "nvidia-networking"
FLINT = Path("/vendor/flint_ext")
PAYLOAD = Path("/payload/firmware")
CATALOG = Path("/catalog/catalog.json")
CATALOG_SIGNATURE = Path("/catalog/catalog.sig")
CATALOG_KEY = Path("/trust/catalog.pem")
CATALOG_DIGEST = Path("/trust/catalog.sha256")
PCI = Path("/sys/bus/pci/devices")
TOOL_VERSION = "4.22.1-417"
TOOL_SHA256 = "a0689c71b2236d3c046dfa5c8ec0eb7a7b93fff0e980915ba31d20aff6278861"
MAX_IMAGE = 64 * 1024 * 1024
MAX_CATALOG = 256 * 1024
MAX_COMPONENTS = 128
MAX_DIAGNOSTIC_REASON = 160
MAX_SYSFS = 4096
MAX_VPD_FIELD = 80
BDF = re.compile(r"[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]")
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
SHA256 = re.compile(r"[0-9a-f]{64}")
REFERENCE = re.compile(r"[a-z0-9][a-z0-9._-]{0,127}")
ACTIVATIONS = {"none", "reset", "reboot", "cold-cycle"}
ED25519_SIGNATURE_BYTES = 64
ED25519_PUBLIC_BYTES = 32
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
VPD_END_TAG = 0x78
VPD_READ_ONLY_TAG = 0x90
VPD_FIELDS = (b"PN", b"EC", b"SN")
# Linux UAPI (include/uapi/linux/fcntl.h, x86-64). Some Python builds omit
# these names even when the running kernel supports sealing.
LINUX_F_ADD_SEALS = 1033
LINUX_F_GET_SEALS = 1034
LINUX_REQUIRED_SEALS = 0x000F  # F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE
type JSONObject = dict[str, Any]


class RefusalError(ValueError):
    """An observation or a required binding could not be verified."""


def read_regular(path: Path, maximum: int) -> bytes:
    """Read a bounded regular file without following a symlink."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= maximum:
            raise RefusalError(f"Invalid bounded input {path.name}")
        data = handle.read(maximum + 1)
        after = os.fstat(fd)
        if len(data) != info.st_size or (info.st_size, info.st_mtime_ns, info.st_ctime_ns) != (
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        ):
            raise RefusalError(f"Input changed while reading {path.name}")
        return data


@contextlib.contextmanager
def sealed(data: bytes) -> Iterator[tuple[str, int]]:
    """Pass an immutable byte snapshot to Flint or OpenSSL."""
    try:
        fd = os.memfd_create("firmware-provider-input", os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
    except (AttributeError, OSError) as exc:
        raise RefusalError("Cannot create an immutable firmware snapshot with memfd") from exc
    with os.fdopen(fd, "w+b") as handle:
        handle.write(data)
        handle.flush()
        handle.seek(0)
        try:
            fcntl.fcntl(fd, LINUX_F_ADD_SEALS, LINUX_REQUIRED_SEALS)
            seals = fcntl.fcntl(fd, LINUX_F_GET_SEALS)
        except OSError as exc:
            raise RefusalError("Cannot enforce immutable firmware snapshot seals") from exc
        if seals & LINUX_REQUIRED_SEALS != LINUX_REQUIRED_SEALS:
            raise RefusalError("Kernel did not report all required firmware snapshot seals")
        yield f"/proc/self/fd/{fd}", fd


def unique_object(pairs: list[tuple[str, Any]]) -> JSONObject:
    """Reject ambiguous JSON objects."""
    result = {}
    for key, value in pairs:
        if key in result:
            raise RefusalError(f"Duplicate JSON field {key}")
        result[key] = value
    return result


def json_object(raw: bytes, schema: str) -> JSONObject:
    """Decode one typed JSON object."""
    value = json.loads(raw, object_pairs_hook=unique_object)
    if not isinstance(value, dict) or value.get("schemaVersion") != schema:
        raise RefusalError("Unsupported JSON schema")
    return value


def catalog() -> list[JSONObject]:
    """Validate catalog custody and return entries for this provider."""
    if not any(
        path.exists() or path.is_symlink() for path in (CATALOG, CATALOG_SIGNATURE, CATALOG_KEY, CATALOG_DIGEST)
    ):
        return []
    with contextlib.ExitStack() as stack:
        data = read_regular(CATALOG, MAX_CATALOG)
        digest = read_regular(CATALOG_DIGEST, 65).decode("ascii").rstrip("\n")
        if not SHA256.fullmatch(digest) or hashlib.sha256(data).hexdigest() != digest:
            raise RefusalError("Catalog bytes differ from the independently pinned SHA-256")
        signature = read_regular(CATALOG_SIGNATURE, ED25519_SIGNATURE_BYTES)
        if len(signature) != ED25519_SIGNATURE_BYTES:
            raise RefusalError("Expected a raw Ed25519 catalog signature")
        public_key = read_regular(CATALOG_KEY, 4096)
        pem = public_key.strip().splitlines()
        if len(pem) != 3:  # noqa: PLR2004 -- Ed25519 public PEM has one base64 line between its markers.
            raise RefusalError("Expected an Ed25519 catalog public key")
        begin, encoded, end = pem
        if (begin, end) != (b"-----BEGIN PUBLIC KEY-----", b"-----END PUBLIC KEY-----"):
            raise RefusalError("Expected an Ed25519 catalog public key")
        der = base64.b64decode(encoded, validate=True)
        if len(der) != len(ED25519_SPKI_PREFIX) + ED25519_PUBLIC_BYTES or not der.startswith(ED25519_SPKI_PREFIX):
            raise RefusalError("Expected an Ed25519 catalog public key")
        contents = (data, signature, public_key)
        (doc, doc_fd), (sig, sig_fd), (key, key_fd) = [stack.enter_context(sealed(content)) for content in contents]
        check = subprocess.run(  # noqa: S603 -- Fixed executable and only sealed local inputs.
            [
                "/usr/bin/openssl",
                "pkeyutl",
                "-verify",
                "-pubin",
                "-inkey",
                key,
                "-rawin",
                "-in",
                doc,
                "-sigfile",
                sig,
            ],
            pass_fds=(doc_fd, sig_fd, key_fd),
            capture_output=True,
            timeout=5,
            check=False,
        )
        if check.returncode:
            raise RefusalError("Catalog signature did not verify")
    items = json_object(data, CATALOG_SCHEMA).get("entries")
    if not isinstance(items, list) or not all(isinstance(row, dict) for row in items):
        raise RefusalError("Invalid catalog entries")
    result = [row for row in items if row.get("provider") == NAME]
    for entry in result:
        validate_entry(entry)
    return result


def validate_entry(entry: JSONObject) -> None:
    """Validate the provider fields needed for assessment and write authority."""
    match, payload, policy = (entry[key] for key in ("match", "payload", "qualification"))
    if (
        not VERSION.fullmatch(entry["targetVersion"])
        or not all(
            isinstance(match[key], str) and match[key]
            for key in ("psid", "pci", "subsystem", "model", "flintDeviceId", "imageType")
        )
        or not isinstance(match["boardRevisions"], list)
        or not match["boardRevisions"]
        or not all(isinstance(revision, str) and revision for revision in match["boardRevisions"])
        or not isinstance(match["personality"], list)
        or len(match["personality"]) != 2  # noqa: PLR2004 -- This provider supports the dual-port board.
        or any(port not in ("ethernet", "infiniband") for port in match["personality"])
    ):
        raise RefusalError("Invalid catalog hardware selector")
    if (
        payload["kind"] != "file"
        or not SHA256.fullmatch(payload["sha256"])
        or not REFERENCE.fullmatch(payload["reference"])
        or type(payload["bytes"]) is not int
        or not 0 < payload["bytes"] <= MAX_IMAGE
    ):
        raise RefusalError("Invalid catalog payload pins")
    if "tool" in entry:
        tool = entry["tool"]
        if tool["sha256"] != TOOL_SHA256 or tool["version"] != TOOL_VERSION:
            raise RefusalError("Signed catalog tool differs from the pinned NVIDIA executable")
    if (
        policy["mode"] not in ("image-only", "write-qualified")
        or not isinstance(policy["fromVersions"], list)
        or not all(VERSION.fullmatch(version) for version in policy["fromVersions"])
        or not isinstance(policy["evidence"], list)
        or not all(isinstance(item, str) and item.strip() for item in policy["evidence"])
    ):
        raise RefusalError("Invalid catalog qualification")
    if policy["mode"] == "image-only" and policy["activation"] is not None:
        raise RefusalError("Image-only catalog entry cannot require an activation")
    if policy["mode"] == "write-qualified" and (
        not policy["fromVersions"] or not policy["evidence"] or policy["activation"] not in ACTIVATIONS
    ):
        raise RefusalError("Incomplete write qualification")
    if policy["mode"] == "write-qualified" and any(
        version_parts(value) >= version_parts(entry["targetVersion"]) for value in policy["fromVersions"]
    ):
        raise RefusalError("Write-qualified predecessors must be older than the target")


def vpd_read_only(block: bytes) -> dict[str, str]:
    """Extract unique VPD identity keywords from one read-only resource."""
    fields = {}
    offset = 0
    while offset < len(block):
        key, width = block[offset : offset + 2], block[offset + 2 : offset + 3]
        if not width:
            raise RefusalError("Truncated PCI VPD keyword")
        offset += 3
        end = offset + width[0]
        if end > len(block):
            raise RefusalError("Truncated PCI VPD value")
        if key in VPD_FIELDS:
            name = key.decode("ascii")
            field = block[offset:end].decode("ascii").strip()
            if name in fields or not field or not field.isprintable() or len(field) > MAX_VPD_FIELD:
                raise RefusalError("Invalid or duplicate PCI VPD identity")
            fields[name] = field
        offset = end
    return fields


def parse_vpd(raw: bytes) -> dict[str, str]:
    """Read PCI VPD resources through the End tag."""
    offset = 0
    fields = {}
    while offset < len(raw):
        tag = raw[offset]
        offset += 1
        if tag == VPD_END_TAG:
            return fields
        if tag & 0x80:
            if offset + 2 > len(raw):
                break
            size = int.from_bytes(raw[offset : offset + 2], "little")
            offset += 2
        else:
            size = tag & 7
        end = offset + size
        if end > len(raw):
            break
        if tag == VPD_READ_ONLY_TAG:
            observed = vpd_read_only(raw[offset:end])
            if fields.keys() & observed.keys():
                raise RefusalError("Duplicate PCI VPD identity resource")
            fields.update(observed)
        offset = end
    raise RefusalError("PCI VPD terminator missing")


def read_sysfs(path: Path) -> str:
    """Read a short Linux sysfs value, whose reported file size may be zero."""
    with path.open("rb") as handle:
        value = handle.read(MAX_SYSFS + 1)
    if len(value) > MAX_SYSFS:
        raise RefusalError("Oversized PCI readback")
    return value.decode("ascii").strip()


def only(items: Iterable[Path]) -> Path:
    """Select a single unambiguous RDMA device."""
    items = list(items)
    if len(items) != 1:
        raise RefusalError("Ambiguous or absent rdma device")
    return items[0]


def pci_field(path: Path) -> str:
    """Read one PCI identity field."""
    value = read_sysfs(path)
    if not re.fullmatch(r"0x[0-9a-f]{4}", value):
        raise RefusalError("Invalid PCI identity")
    return value[2:]


def identity(device: Path) -> JSONObject:
    """Read stable adapter identity and the driver's running firmware version."""
    with (device / "vpd").open("rb") as handle:
        vpd = parse_vpd(handle.read(65536))
    rdma = only((device / "infiniband").iterdir())
    psid = read_sysfs(rdma / "board_id")
    running = read_sysfs(rdma / "fw_ver")
    if not re.fullmatch(r"[A-Za-z0-9_]{4,32}", psid) or not VERSION.fullmatch(running):
        raise RefusalError("Invalid running firmware identity")
    if not {"PN", "EC", "SN"} <= vpd.keys():
        raise RefusalError("PCI VPD lacks a part number, board revision or serial")
    model, revision, serial = (vpd[field] for field in ("PN", "EC", "SN"))
    if serial.lower() in {"unknown", "n/a", "none", "000000"}:
        raise RefusalError("PCI VPD has no stable serial")
    subsystem = f"{pci_field(device / 'subsystem_vendor')}:{pci_field(device / 'subsystem_device')}"
    ports = rdma / "ports"
    if {port.name for port in ports.iterdir()} != {"1", "2"}:
        raise RefusalError("Expected exactly two enumerated ports")
    personality = [read_sysfs(ports / port / "link_layer").lower() for port in ("1", "2")]
    if any(mode not in ("ethernet", "infiniband") for mode in personality):
        raise RefusalError("Unknown port personality")
    pci = f"{pci_field(device / 'vendor')}:{pci_field(device / 'device')}"
    fields = [serial, model, subsystem, psid, revision, personality, pci]
    identifier = NAME + ":" + hashlib.sha256(json.dumps(fields, separators=(",", ":")).encode()).hexdigest()
    return {
        "id": identifier,
        "matchKeys": [f"pci:{device.name}"],
        "serial": serial,
        "model": model,
        "subsystem": subsystem,
        "psid": psid,
        "boardRevision": revision,
        "personality": personality,
        "pci": pci,
        "runningVersion": running,
    }


def inventory() -> Iterator[JSONObject]:
    """Enumerate NVIDIA functions and read supported identities."""
    for device in sorted(PCI.iterdir()):
        if not BDF.fullmatch(device.name) or pci_field(device / "vendor") != "15b3":
            continue
        if pci_field(device / "device") != "1003":
            yield {
                "id": f"{NAME}:unsupported:{device.name}",
                "matchKeys": [f"pci:{device.name}"],
                "runningVersion": None,
                "status": "unsupported",
                "reason": "device-family-unqualified",
            }
            continue
        try:
            yield identity(device)
        except (OSError, ValueError, KeyError) as exc:
            yield {
                "id": f"{NAME}:unavailable:{device.name}",
                "matchKeys": [f"pci:{device.name}"],
                "runningVersion": None,
                "status": "assessment-failed",
                "reason": str(exc),
            }


def flint(*args: str, fd: int | None = None, timeout: int = 25) -> subprocess.CompletedProcess[str]:
    """Run the pinned vendor program with no interactive input."""
    return subprocess.run(  # noqa: S603 -- Pinned vendor binary and validated device/file arguments.
        [str(FLINT), *args],
        pass_fds=() if fd is None else (fd,),
        capture_output=True,
        stdin=subprocess.DEVNULL,
        text=True,
        timeout=timeout,
        check=False,
        env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"},
    )


def checked_flint(*args: str, fd: int | None = None) -> str:
    """Run a vendor command that must succeed before proceeding."""
    result = flint(*args, fd=fd)
    if result.returncode:
        raise RefusalError(f"Flint did not accept {args[-1]} (exit {result.returncode})")
    return result.stdout


def check_tool() -> None:
    """Check the locally supplied executable against the tool pin."""
    if hashlib.sha256(read_regular(FLINT, 48 * 1024 * 1024)).hexdigest() != TOOL_SHA256:
        raise RefusalError("Unsupported or unpinned Flint binary")
    if not re.match(r"^flint, mft 4\.22\.1-417,", checked_flint("-v")):
        raise RefusalError("Unexpected Flint version")


def query(text: str) -> dict[str, str]:
    """Parse required Flint query fields without inspecting the flash format."""
    observation = {}
    for key in ("PSID", "FW Version", "Device ID", "Image type"):
        matches = re.findall(r"^" + re.escape(key) + r":[ \t]*([^\r\n]+)$", text, re.MULTILINE)
        if len(matches) != 1:
            raise RefusalError(f"Missing or ambiguous Flint query field {key}")
        observation[key] = matches[0].strip()
    if not VERSION.fullmatch(observation["FW Version"]):
        raise RefusalError("Invalid image or stored firmware version")
    return observation


def inspect_image(path: str, fd: int) -> dict[str, str]:
    """Query and verify the exact immutable firmware image."""
    observation = query(checked_flint("-i", path, "query", fd=fd))
    if "FW image verification succeeded." not in checked_flint("-i", path, "verify", fd=fd):
        raise RefusalError("Flint did not verify the image")
    return observation


def exact_component(component: JSONObject, selector: JSONObject) -> bool:
    """Match the stable fields carried in the approved step."""
    return all(
        component.get(key) == selector.get(key) and component.get(key) is not None
        for key in ("id", "serial", "model", "subsystem", "psid")
    )


def selector_matches(device: JSONObject, match: JSONObject) -> bool:
    """Match hardware against the full catalog selector."""
    fields = ("pci", "subsystem", "model", "psid", "personality")
    return all(device[key] == match[key] for key in fields) and device["boardRevision"] in match["boardRevisions"]


def version_parts(version: str) -> tuple[int, ...]:
    """Compare the three decimal firmware version components numerically."""
    return tuple(map(int, version.split(".")))


def transition(entry: JSONObject, running: str) -> str:
    """Classify a running version against the signed catalog and target."""
    current, target = version_parts(running), version_parts(entry["targetVersion"])
    if current == target:
        return "up-to-date"
    if current > target:
        return "newer-installed"
    policy = entry["qualification"]
    if policy["mode"] == "image-only":
        return "image-only"
    if current not in {version_parts(value) for value in policy["fromVersions"]}:
        return "unsupported-direct-transition"
    return "write-qualified"


def approved_update(entry: JSONObject, running: str) -> JSONObject | None:
    """Return an executable update only for a qualified predecessor and target."""
    if transition(entry, running) != "write-qualified":
        return None
    policy = entry["qualification"]
    descriptor = entry["payload"]
    return {
        "targetVersion": entry["targetVersion"],
        "payload": {key: descriptor[key] for key in ("kind", "sha256", "reference")},
        "activation": policy["activation"],
        "requires": [],
    }


def payload_bytes(descriptor: JSONObject) -> bytes:
    """Bind the supplied payload bytes to the signed catalog entry."""
    content = read_regular(PAYLOAD, MAX_IMAGE)
    if hashlib.sha256(content).hexdigest() != descriptor["sha256"] or len(content) != descriptor["bytes"]:
        raise RefusalError("Payload bytes do not match catalog")
    return content


def bind_image(entry: JSONObject, observation: dict[str, str]) -> None:
    """Bind Flint image metadata to the signed selector and target."""
    match = entry["match"]
    expected = (match["psid"], entry["targetVersion"], match["flintDeviceId"], match["imageType"])
    if tuple(observation[key] for key in ("PSID", "FW Version", "Device ID", "Image type")) != expected:
        raise RefusalError("Flint image identity does not match the signed catalog")


def assess_device(device: JSONObject, entries: list[JSONObject]) -> JSONObject:  # noqa: PLR0911 -- Explicit assessment outcomes.
    """Report exact identity, a read-only match or an executable update."""
    if "status" in device:
        return {**device, "updates": []}
    matched = [entry for entry in entries if selector_matches(device, entry["match"])]
    # The initial workflow mounts a single candidate file. Refuse ambiguity before any update can be offered.
    if len(matched) != 1:
        reason = "no-exact-catalog-match" if not matched else "ambiguous-catalog-match"
        return {**device, "status": "unsupported", "reason": reason, "updates": []}
    entry = matched[0]
    candidate = {"reference": entry["payload"]["reference"], "targetVersion": entry["targetVersion"]}
    classification = transition(entry, device["runningVersion"])
    if classification == "up-to-date":
        return {**device, "status": "up-to-date", "candidate": candidate, "updates": []}
    if classification == "newer-installed":
        return {**device, "status": "unsupported", "reason": classification, "candidate": candidate, "updates": []}
    try:
        check_tool()
        with sealed(payload_bytes(entry["payload"])) as (path, fd):
            bind_image(entry, inspect_image(path, fd))
    except FileNotFoundError:
        return {
            **device,
            "status": "unsupported",
            "reason": "tool-or-image-unavailable",
            "candidate": candidate,
            "updates": [],
        }
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        return {**device, "status": "assessment-failed", "reason": str(exc), "candidate": candidate, "updates": []}
    candidate["imageVerified"] = True
    update = approved_update(entry, device["runningVersion"])
    if update is None:
        return {
            **device,
            "status": "unsupported",
            "reason": "write-path-unqualified" if classification == "image-only" else classification,
            "candidate": candidate,
            "updates": [],
        }
    return {**device, "status": "update-available", "candidate": candidate, "updates": [update]}


def apply(request: JSONObject, devices: list[JSONObject], entries: list[JSONObject]) -> JSONObject:
    """Recheck a step and invoke its selected device and payload once."""
    matches = [device for device in devices if exact_component(device, request["component"])]
    if len(matches) != 1:
        raise RefusalError("Approved stable component is absent or ambiguous")
    device = matches[0]
    running = device["runningVersion"]
    if running != request["previousVersion"] or running == request["targetVersion"]:
        raise RefusalError("Running version no longer matches the approved predecessor")
    applicable = [entry for entry in entries if selector_matches(device, entry["match"])]
    expected = {key: request[key] for key in ("targetVersion", "payload", "activation", "requires")}
    if len(applicable) != 1 or approved_update(applicable[0], running) != expected:
        raise RefusalError("No exact write-qualified catalog entry for the approved step")
    entry = applicable[0]
    pci = device["matchKeys"][0].removeprefix("pci:")
    if not BDF.fullmatch(pci):
        raise RefusalError("Malformed selected PCI address")
    check_tool()
    with sealed(payload_bytes(entry["payload"])) as (path, fd):
        bind_image(entry, inspect_image(path, fd))
        found = query(checked_flint("-d", pci, "query"))
        if (found["PSID"], found["Device ID"], found["Image type"], found["FW Version"]) != (
            device["psid"],
            entry["match"]["flintDeviceId"],
            entry["match"]["imageType"],
            running,
        ):
            raise RefusalError("Selected adapter flash identity differs from its running predecessor")
        if identity(PCI / pci) != device:
            raise RefusalError("Selected adapter changed before write")
        try:
            result = flint("-d", pci, "-i", path, "-y", "burn", fd=fd, timeout=300)
        except OSError, subprocess.SubprocessError:
            return {"status": "unknown", "diagnostics": "Flint exit was unavailable after invocation"}
        if result.returncode:
            return {"status": "unknown", "diagnostics": f"Flint exited {result.returncode} after invocation"}
    return {"status": "write-accepted", "runningVersion": running, "activation": request["activation"]}


def verify(request: JSONObject, devices: list[JSONObject]) -> JSONObject:
    """Verify the running firmware after activation by stable identity."""
    matches = [device for device in devices if exact_component(device, request["component"])]
    if len(matches) != 1:
        return {"status": "unavailable", "runningVersion": None}
    running = matches[0]["runningVersion"]
    return {
        "status": "verified" if running == request["targetVersion"] else "not-at-target",
        "runningVersion": running,
        "component": request["component"],
    }


def handle(operation: str, request: JSONObject) -> JSONObject:
    """Dispatch one operation without contacting a controller."""
    if operation == "inspect-image":
        check_tool()
        image = read_regular(PAYLOAD, MAX_IMAGE)
        digest = hashlib.sha256(image).hexdigest()
        if digest != request.get("sha256"):
            raise RefusalError("Offline image does not match the supplied digest")
        with sealed(image) as (path, fd):
            return {
                "status": "ok",
                "toolVersion": TOOL_VERSION,
                "imageSHA256": digest,
                "image": inspect_image(path, fd),
            }
    devices = list(inventory())
    if operation == "verify":
        return verify(request, devices)
    entries = catalog()
    if operation == "apply":
        return apply(request, devices, entries)
    return {"status": "ok", "components": assessment_rows(devices, entries)}


def assessment_rows(devices: list[JSONObject], entries: list[JSONObject]) -> list[JSONObject]:
    """Project assessment findings onto the v1 controller's strict field set."""
    if len(devices) > MAX_COMPONENTS:
        raise RefusalError("NVIDIA inventory exceeds the provider limit")
    seen: dict[str, int] = {}
    for item in devices:
        seen[item["id"]] = seen.get(item["id"], 0) + 1
    result = []
    for item in devices:
        if seen[item["id"]] > 1:
            alias = item["matchKeys"][0].removeprefix("pci:")
            result.append(
                {
                    "id": f"{NAME}:unavailable:{alias}",
                    "matchKeys": item["matchKeys"],
                    "runningVersion": None,
                    "status": "assessment-failed",
                    "updates": [],
                    "diagnostics": '{"reason":"ambiguous-stable-identity"}',
                }
            )
            continue
        assessed = assess_device(item, entries)
        row = {
            key: assessed[key]
            for key in (
                "id",
                "matchKeys",
                "runningVersion",
                "status",
                "updates",
                "serial",
                "model",
                "subsystem",
                "psid",
            )
            if key in assessed
        }
        details = {
            key: assessed[key] for key in ("pci", "boardRevision", "personality", "candidate") if key in assessed
        }
        if "reason" in assessed:
            details["reason"] = assessed["reason"][:MAX_DIAGNOSTIC_REASON]
        if details:
            row["diagnostics"] = json.dumps(details, ensure_ascii=True, separators=(",", ":"))
        result.append(row)
    return result


def main() -> None:
    """Read one request and emit one result on stdout."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("assess", "apply", "verify", "inspect-image"))
    operation = parser.parse_args().operation
    try:
        raw = sys.stdin.buffer.read(MAX_CATALOG + 1)
        if len(raw) > MAX_CATALOG:
            raise RefusalError("Provider request exceeds its size limit")
        request = json_object(raw, SCHEMA)
        result = handle(operation, request)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        statuses = {
            "apply": "refused-before-write",
            "verify": "unavailable",
            "assess": "assessment-failed",
            "inspect-image": "failed",
        }
        result = {"status": statuses[operation], "diagnostics": str(exc)[:240]}
        if operation == "verify":
            result["runningVersion"] = None
        elif operation == "assess":
            result["components"] = []
    sys.stdout.write(
        json.dumps({"schemaVersion": SCHEMA, "provider": NAME, "operation": operation, **result}, allow_nan=False)
        + "\n"
    )


if __name__ == "__main__":
    main()
