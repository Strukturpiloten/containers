"""Scoped fwupdmgr client for the Strukturbo firmware provider contract."""

# ruff: noqa: INP001

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

SCHEMA = "strukturbo.firmware-provider/v1"
PAYLOAD = Path("/payload/firmware")
DEVICE_ID = re.compile(r"[0-9a-f]{40}")
SHA = re.compile(r"[0-9a-f]{64}")
PCI = re.compile(r"(?:^|[=/])([0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7])(?:$|/)")
PCI_ID = re.compile(r"PCI\\VEN_([0-9A-F]{4})&DEV_([0-9A-F]{4})&SUBSYS_([0-9A-F]{4})([0-9A-F]{4})(?:&REV_[0-9A-F]{2})?")
PCI_DEVICES = Path("/sys/bus/pci/devices")
MAX_MESSAGE = 1024 * 1024
FWUPD_NOTHING_TO_DO = 2

type JSON = dict[str, Any]


class FwupdError(ValueError):
    """A qualified fwupd command or its evidence was unavailable."""


def fwupd(command: str, *args: str, no_updates: bool = False, install: bool = False) -> JSON:
    """Invoke the fixed fwupdmgr binary against the host bus."""
    options = ["--json", "--no-unreported-check", "--no-metadata-check", "--no-remote-check"]
    if command == "get-devices":
        options.append("--show-all")
    if install:
        options += ["--assume-yes", "--no-reboot-check"]
    # The binary and command names are fixed; identifiers are validated and paths are local.
    process = subprocess.run(  # noqa: S603
        ["/usr/bin/fwupdmgr", *options, command, *args],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=900 if install else 45,
        check=False,
        env={
            "PATH": "/usr/bin:/bin",
            "LC_ALL": "C",
            "DBUS_SYSTEM_BUS_ADDRESS": "unix:path=/run/dbus/system_bus_socket",
        },
    )
    if no_updates and process.returncode == FWUPD_NOTHING_TO_DO:
        return {"Devices": []}
    if process.returncode:
        msg = f"fwupdmgr {command} failed with exit status {process.returncode}"
        raise FwupdError(msg)
    if install:
        return {}
    if len(process.stdout) > MAX_MESSAGE:
        msg = "fwupdmgr response exceeded the provider limit"
        raise FwupdError(msg)
    obj = json.loads(process.stdout)
    if not isinstance(obj, dict):
        msg = "fwupdmgr response was not a JSON object"
        raise FwupdError(msg)
    return obj


def _devices(command: str = "get-devices", *args: str) -> list[JSON]:
    entries = fwupd(command, *args, no_updates=command == "get-updates").get("Devices")
    if not isinstance(entries, list) or not all(isinstance(row, dict) for row in entries):
        msg = "fwupdmgr did not return a device list"
        raise FwupdError(msg)
    return entries


def _flags(record: JSON) -> set[str]:
    return set(record.get("Flags", []))


def _pci_alias(device: JSON) -> str | None:
    ids = {match.groups() for value in device.get("InstanceIds", []) if (match := PCI_ID.fullmatch(value))}
    if not ids:
        return None
    fields = ("vendor", "device", "subsystem_vendor", "subsystem_device")
    matches = []
    for path in PCI_DEVICES.glob("*"):
        if not PCI.fullmatch(path.name):
            continue
        try:
            observed = tuple((path / field).read_text().strip().removeprefix("0x").upper() for field in fields)
        except OSError:
            continue
        if observed in ids:
            matches.append(path.name)
    return "pci:" + matches[0] if len(matches) == 1 else None


def _identity(device: JSON) -> JSON:
    identifier = device.get("DeviceId", "")
    if not DEVICE_ID.fullmatch(identifier):
        msg = "fwupd did not supply a stable device ID"
        raise FwupdError(msg)
    matches = []
    physical = device.get("PhysicalId", "")
    if isinstance(physical, str) and (match := PCI.search(physical.lower())):
        matches.append("pci:" + match.group(1))
    elif alias := _pci_alias(device):
        matches.append(alias)
    return {"id": "fwupd:" + identifier, "matchKeys": matches}


def _exact_device(component: JSON) -> JSON:
    if not isinstance(component, dict) or not component.get("id", "").startswith("fwupd:"):
        msg = "Invalid approved component"
        raise FwupdError(msg)
    rows = [row for row in _devices() if "fwupd:" + row.get("DeviceId", "") == component["id"]]
    if len(rows) != 1 or _identity(rows[0]) != {"id": component["id"], "matchKeys": component.get("matchKeys", [])}:
        msg = "Approved stable device is unavailable or ambiguous"
        raise FwupdError(msg)
    return rows[0]


def _activation(device: JSON, release: JSON) -> str:
    requirements = _flags(device) | _flags(release)
    protocols = device.get("Protocol", device.get("Protocols", []))
    if isinstance(protocols, str):
        protocols = [protocols]
    capsule = "org.uefi.capsule" in protocols or device.get("Plugin") in {"uefi_capsule", "uefi-capsule", "uefi_esrt"}
    if "needs-shutdown" in requirements:
        return "cold-cycle"
    if capsule or "needs-reboot" in requirements:
        return "reboot"
    if "needs-activation" in requirements or "needs-replug" in requirements:
        return "reset"
    return "none"


def _required_reason(device: JSON) -> str | None:
    problems = device.get("Problems", [])
    if problems:
        return "fwupd device prerequisites: " + ", ".join(str(problem) for problem in problems)[:220]
    if device.get("UpdateError"):
        return "fwupd reports a missing update prerequisite"
    if "updatable" not in _flags(device) and "updatable-hidden" not in _flags(device):
        return "device has no qualified update method"
    if "supported" not in _flags(device):
        return "device has no applicable metadata in configured remotes"
    return None


def _release_pin(release: JSON) -> dict[str, str] | None:
    hashes = {
        value.lower()
        for value in release.get("Checksum", [])
        if isinstance(value, str) and SHA.fullmatch(value.lower())
    }
    urls = [
        url
        for url in release.get("Locations", [])
        if isinstance(url, str)
        and urlsplit(url).scheme == "https"
        and urlsplit(url).hostname is not None
        and not urlsplit(url).username
        and not urlsplit(url).query
        and not urlsplit(url).fragment
    ]
    for url in urls:
        prefix = Path(urlsplit(url).path).name.split("-", 1)[0].lower()
        if prefix in hashes:
            return {"kind": "file", "sha256": prefix, "reference": "fwupd-sha256-" + prefix}
    if len(hashes) == 1 and urls:
        value = next(iter(hashes))
        return {"kind": "file", "sha256": value, "reference": "fwupd-sha256-" + value}
    return None


def _candidates(device: JSON) -> list[JSON]:
    device_id = device["DeviceId"]
    rows = _devices("get-updates", device_id)
    if any(row.get("DeviceId") != device_id for row in rows) or len(rows) > 1:
        msg = "fwupd returned updates outside the selected device"
        raise FwupdError(msg)
    return rows[0].get("Releases", []) if rows else []


def assess() -> JSON:
    """Report each enumerated component and its applicable pinned releases."""
    results = []
    seen = set()
    for device in _devices():
        try:
            component = _identity(device)
        except TypeError, FwupdError:
            results.append(
                {
                    "id": None,
                    "matchKeys": [],
                    "runningVersion": None,
                    "updates": [],
                    "status": "assessment-failed",
                    "diagnostics": "fwupd did not supply a stable device ID",
                }
            )
            continue
        if component["id"] in seen:
            msg = "fwupd returned duplicate device identities"
            raise FwupdError(msg)
        seen.add(component["id"])
        result = {**component, "runningVersion": device.get("Version"), "updates": []}
        reason = _required_reason(device)
        try:
            if reason:
                result.update(status="unsupported", diagnostics=reason)
            else:
                releases = _candidates(device)
                for release in releases:
                    pin = _release_pin(release)
                    target = release.get("Version")
                    if not pin or not target or target == result["runningVersion"]:
                        continue
                    result["updates"].append(
                        {
                            "targetVersion": target,
                            "payload": pin,
                            "activation": _activation(device, release),
                            "requires": [],
                        }
                    )
                    break
                if result["updates"]:
                    result["status"] = "update-available"
                elif releases:
                    result.update(status="unsupported", diagnostics="releases lack an unambiguous SHA-256 cabinet pin")
                else:
                    result["status"] = "up-to-date"
        except ValueError, OSError, subprocess.TimeoutExpired:
            result.update(status="assessment-failed", updates=[], diagnostics="fwupd release assessment failed")
        results.append(result)
    return {"status": "ok", "components": results}


def verify(request: JSON) -> JSON:
    """Re-enumerate the exact component and report its running version."""
    component = request["component"]
    device = _exact_device(component)
    running = device.get("Version")
    if "needs-activation" in _flags(device):
        return {
            "component": component,
            "status": "unavailable",
            "diagnostics": "fwupd still reports pending activation",
        }
    result = "verified" if running == request["targetVersion"] else "not-at-target" if running else "unavailable"
    return {"component": component, "runningVersion": running, "status": result}


def _prepare_apply(request: JSON) -> JSON:
    component = request["component"]
    device = _exact_device(component)
    if _required_reason(device) or not device.get("Version") or device["Version"] != request["previousVersion"]:
        msg = "Approved device version or write prerequisites changed"
        raise FwupdError(msg)
    target = request["targetVersion"]
    payload = request["payload"]
    matches = [
        release
        for release in _candidates(device)
        if release.get("Version") == target
        and _release_pin(release) == payload
        and _activation(device, release) == request["activation"]
    ]
    if len(matches) != 1 or payload.get("kind") != "file" or not SHA.fullmatch(payload.get("sha256", "")):
        msg = "Approved release is no longer an exact applicable update"
        raise FwupdError(msg)
    with PAYLOAD.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != payload["sha256"]:
            msg = "Approved cabinet checksum mismatch"
            raise FwupdError(msg)
    details = _devices("get-details", str(PAYLOAD))
    guids = set(device.get("Guid", []))
    if len(details) != 1 or not guids.intersection(details[0].get("Guid", [])):
        msg = "Cabinet does not describe one exact compatible component"
        raise FwupdError(msg)
    versions = {release.get("Version") for release in details[0].get("Releases", [])}
    if not versions:
        versions = {details[0].get("Version")}
    if versions != {target}:
        msg = "Cabinet target version differs from the approved release"
        raise FwupdError(msg)
    return device


def apply(request: JSON) -> JSON:
    """Request installation of one approved local cabinet on one device."""
    device = _prepare_apply(request)
    try:
        fwupd("local-install", str(PAYLOAD), device["DeviceId"], install=True)
    except OSError, ValueError, subprocess.TimeoutExpired:
        return {
            "status": "unknown",
            "component": request["component"],
            "diagnostics": "fwupd invocation did not acknowledge a write",
        }
    return {"status": "write-accepted", "component": request["component"], "activation": request["activation"]}


def main() -> int:
    """Read one JSON request and write one JSON response."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("assess", "apply", "verify"))
    operation = parser.parse_args().operation
    try:
        raw = sys.stdin.buffer.read(MAX_MESSAGE + 1)
        if len(raw) > MAX_MESSAGE:
            msg = "Oversized provider request"
            raise FwupdError(msg)
        request = json.loads(raw)
        if not isinstance(request, dict) or request.get("schemaVersion") != SCHEMA:
            msg = "Invalid provider request version"
            raise FwupdError(msg)
        result = {"assess": lambda _: assess(), "apply": apply, "verify": verify}[operation](request)
    except (AttributeError, ValueError, OSError, TypeError, KeyError, subprocess.TimeoutExpired) as exc:
        status = {"assess": "assessment-failed", "apply": "refused-before-write", "verify": "unavailable"}[operation]
        message = str(exc) if isinstance(exc, FwupdError) else "Malformed input or unavailable fwupd evidence"
        result = {"status": status, "diagnostics": message[:500]}
        if operation == "assess":
            result["components"] = []
    sys.stdout.write(
        json.dumps({"schemaVersion": SCHEMA, "provider": "fwupd", "operation": operation, **result}, allow_nan=False)
        + "\n"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
