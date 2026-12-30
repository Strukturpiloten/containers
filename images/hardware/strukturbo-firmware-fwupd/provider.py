"""Scoped fwupd daemon client for the Strukturbo firmware provider contract."""

# ruff: noqa: INP001

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import re
import selectors
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit
from xml.etree import ElementTree as ET

if TYPE_CHECKING:
    from collections.abc import Iterator

SCHEMA = "strukturbo.firmware-provider/v1"
PAYLOAD = Path("/payload/firmware")
DEVICE_ID = re.compile(r"[0-9a-f]{40}")
SHA = re.compile(r"[0-9a-f]{64}")
PCI = re.compile(r"(?:^|[=/])([0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7])(?:$|/)")
PCI_ID = re.compile(r"PCI\\VEN_([0-9A-F]{4})&DEV_([0-9A-F]{4})&SUBSYS_([0-9A-F]{4})([0-9A-F]{4})(?:&REV_[0-9A-F]{2})?")
PCI_DEVICES = Path("/sys/bus/pci/devices")
MAX_MESSAGE = 1024 * 1024
BUS = "org.freedesktop.fwupd"
NOTHING_TO_DO = BUS + ".NothingToDo"
MAX_CABINET = 1024**3
CAB_MEMBER = re.compile(r"[A-Za-z0-9_.+-]+")

type JSON = dict[str, Any]


class FwupdError(ValueError):
    """A qualified fwupd command or its evidence was unavailable."""


class DaemonError(FwupdError):
    """Represent a typed remote method failure."""

    def __init__(self, method: str, name: str) -> None:
        """Retain the remote error name without exposing the diagnostic body."""
        self.name = name
        super().__init__(f"fwupd {method} failed: {name}")


class Daemon:
    """Use the pinned daemon owner for inventory, cabinet inspection and install."""

    def __init__(self) -> None:
        """Connect to the system bus and pin the daemon version and owner."""
        import gi  # noqa: PLC0415 -- Only the OCI runtime needs GObject bindings.

        gi.require_version("Fwupd", "2.0")
        from gi.repository import Fwupd, Gio, GLib  # noqa: PLC0415

        self.fwupd, self.gio, self.glib = Fwupd, Gio, GLib
        flags = (
            Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT
            | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION
            | Gio.DBusConnectionFlags.CROSS_NAMESPACE
        )
        try:
            self.connection = Gio.DBusConnection.new_for_address_sync(
                "unix:path=/run/dbus/system_bus_socket", flags, None, None
            )
            proxy = Gio.DBusProxy.new_sync(
                self.connection,
                Gio.DBusProxyFlags.DO_NOT_AUTO_START | Gio.DBusProxyFlags.DO_NOT_CONNECT_SIGNALS,
                None,
                BUS,
                "/",
                BUS,
                None,
            )
            self.owner = proxy.get_name_owner()
            version = proxy.get_cached_property("DaemonVersion")
        except GLib.Error as error:
            msg = "fwupd daemon connection is unavailable"
            raise FwupdError(msg) from error
        if self.owner is None or version is None or version.unpack() != "2.1.9":
            msg = "fwupd daemon does not match qualified queue semantics (2.1.9)"
            raise FwupdError(msg)

    def _call(self, method: str, signature: str, args: tuple, *, fd: int | None = None) -> Any:  # noqa: ANN401
        params = self.glib.Variant(signature, args)
        flags = self.gio.DBusCallFlags.NO_AUTO_START
        try:
            if fd is None:
                return self.connection.call_sync(self.owner, "/", BUS, method, params, None, flags, 45_000, None)
            os.lseek(fd, 0, os.SEEK_SET)
            fds = self.gio.UnixFDList.new()
            fds.append(fd)
            timeout = 900_000 if method == "Install" else 45_000
            result, _ = self.connection.call_with_unix_fd_list_sync(
                self.owner, "/", BUS, method, params, None, flags, timeout, fds, None
            )
        except self.glib.Error as error:
            name = self.gio.DBusError.get_remote_error(error)
            if not name or not re.fullmatch(r"[A-Za-z0-9_.]{1,128}", name):
                name = "D-Bus transport error"
            raise DaemonError(method, name) from error
        return result

    def _rows(self, reply: Any, kind: Any) -> list[JSON]:  # noqa: ANN401
        if reply.get_type_string() != "(aa{sv})" or reply.get_size() > MAX_MESSAGE:
            msg = "Unexpected fwupd evidence format or size"
            raise FwupdError(msg)
        rows = reply.get_child_value(0)
        output = []
        for index in range(rows.n_children()):
            item = kind.new()
            if not item.from_variant(rows.get_child_value(index)):
                msg = "fwupd evidence could not be decoded"
                raise FwupdError(msg)
            output.append(json.loads(item.to_json_string(self.fwupd.CodecFlags.TRUSTED)))
        return output

    def devices(self) -> list[JSON]:
        """Read all active devices without CLI filtering."""
        return self._rows(self._call("GetDevices", "()", ()), self.fwupd.Device)

    def releases(self, identifier: str, *, upgrades: bool = True) -> list[JSON]:
        """Read releases while retaining the daemon's typed failure."""
        method = "GetUpgrades" if upgrades else "GetReleases"
        return self._rows(self._call(method, "(s)", (identifier,)), self.fwupd.Release)

    def details(self, fd: int) -> list[JSON]:
        """Ask the daemon to inspect the exact sealed cabinet."""
        return self._rows(self._call("GetDetails", "(h)", (0,), fd=fd), self.fwupd.Device)

    def install(self, identifier: str, fd: int) -> None:
        """Request one install without reinstall, downgrade or branch override flags."""
        self._call("Install", "(sha{sv})", (identifier, 0, {}), fd=fd)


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


def _exact_device(component: JSON, devices: list[JSON]) -> JSON:
    identifier = component.get("id", "").removeprefix("fwupd:")
    if not DEVICE_ID.fullmatch(identifier) or component["id"] != "fwupd:" + identifier:
        msg = "Invalid approved component"
        raise FwupdError(msg)
    rows = [row for row in devices if row.get("DeviceId") == identifier]
    if len(rows) != 1:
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


def _availability(device: JSON) -> tuple[str, str] | None:
    flags = _flags(device)
    problems = device.get("Problems", [])
    if (
        problems
        or device.get("UpdateError")
        or flags & {"updatable-hidden", "only-explicit-updates", "needs-activation"}
        or device.get("UpdateState") == "needs-reboot"
    ):
        return "assessment-failed", "fwupd update inhibited by device prerequisites or pending activation"
    if not flags & {"updatable", "supported"}:
        return "unsupported", "fwupd reports no supported update path"
    if "updatable" not in flags:
        return "assessment-failed", "fwupd supports this device but cannot currently update it"
    if "supported" not in flags or not device.get("Version"):
        return "assessment-failed", "fwupd update metadata or running version is unavailable"
    return None


def _write_scope(device: JSON, devices: list[JSON]) -> None:
    identifier = device["DeviceId"]
    # fwupd 2.1.9 substitutes DeviceId when CompositeId is absent.
    ids = [row.get("DeviceId", "") for row in devices]
    if (
        any(not DEVICE_ID.fullmatch(value) for value in ids)
        or len(set(ids)) != len(ids)
        or device.get("CompositeId", identifier) != identifier
        or device.get("ParentDeviceId")
        or any(
            row["DeviceId"] != identifier
            and (row.get("CompositeId") == identifier or row.get("ParentDeviceId") == identifier)
            for row in devices
        )
    ):
        msg = "fwupd composite or ambiguous device scope is ineligible"
        raise FwupdError(msg)
    if "install-all-releases" in _flags(device):
        msg = "fwupd device requires a multi-release install"
        raise FwupdError(msg)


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


def _current_release(daemon: Daemon, device: JSON) -> bool:
    # NothingToDo also means inhibited, no matching catalogue or no approved
    # release. Only compatible current/older catalogue rows establish currency.
    releases = daemon.releases(device["DeviceId"], upgrades=False)
    return bool(releases) and all(
        release.get("Version")
        and not _flags(release) & {"is-upgrade", "is-alternate-branch", "blocked-approval"}
        and (release["Version"] == device["Version"] or "is-downgrade" in _flags(release))
        for release in releases
    )


def _assess_updates(daemon: Daemon, device: JSON, devices: list[JSON]) -> JSON:
    if availability := _availability(device):
        return {"status": availability[0], "diagnostics": availability[1]}
    try:
        _write_scope(device, devices)
        try:
            releases = daemon.releases(device["DeviceId"])
        except DaemonError as exc:
            if exc.name != NOTHING_TO_DO:
                raise
            if _current_release(daemon, device):
                return {"status": "up-to-date"}
            raise
    except FwupdError as exc:
        return {"status": "assessment-failed", "diagnostics": str(exc)}
    for release in releases:
        pin = _release_pin(release)
        target = release.get("Version")
        if pin and target and target != device["Version"]:
            return {
                "status": "update-available",
                "updates": [
                    {
                        "targetVersion": target,
                        "payload": pin,
                        "activation": _activation(device, release),
                        "requires": [],
                    }
                ],
            }
    return {"status": "assessment-failed", "diagnostics": "no applicable release with an unambiguous cabinet pin"}


def assess(daemon: Daemon) -> JSON:
    """Report each enumerated component and its applicable pinned releases."""
    results = []
    seen = set()
    devices = daemon.devices()
    for device in devices:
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
        result.update(_assess_updates(daemon, device, devices))
        results.append(result)
    return {"status": "ok", "components": results}


def verify(daemon: Daemon, request: JSON) -> JSON:
    """Re-enumerate the exact component and report its running version."""
    component = request["component"]
    device = _exact_device(component, daemon.devices())
    running = device.get("Version")
    if "needs-activation" in _flags(device) or device.get("UpdateState") == "needs-reboot":
        return {
            "component": component,
            "runningVersion": running,
            "status": "unavailable",
            "diagnostics": "fwupd still reports pending activation",
        }
    result = "verified" if running == request["targetVersion"] else "not-at-target" if running else "unavailable"
    return {"component": component, "runningVersion": running, "status": result}


@contextmanager
def _sealed_cabinet(digest: str) -> Iterator[int]:
    fd = os.memfd_create("fwupd-approved-cabinet", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    try:
        measured = hashlib.sha256()
        size = 0
        with PAYLOAD.open("rb") as source, os.fdopen(fd, "wb", closefd=False) as snapshot:
            while chunk := source.read(256 * 1024):
                size += len(chunk)
                if size > MAX_CABINET:
                    msg = "Cabinet exceeds the provider RAM limit"
                    raise FwupdError(msg)
                measured.update(chunk)
                snapshot.write(chunk)
        if not size or measured.hexdigest() != digest:
            msg = "Approved cabinet checksum mismatch"
            raise FwupdError(msg)
        # Some CPython builds omit the constants from Linux's fcntl ABI.
        seals = (
            getattr(fcntl, "F_SEAL_WRITE", 0x08)
            | getattr(fcntl, "F_SEAL_GROW", 0x04)
            | getattr(fcntl, "F_SEAL_SHRINK", 0x02)
            | getattr(fcntl, "F_SEAL_SEAL", 0x01)
        )
        fcntl.fcntl(fd, getattr(fcntl, "F_ADD_SEALS", 1033), seals)
        yield fd
    finally:
        os.close(fd)


def _cabinet_output(fd: int, *options: str) -> bytes:
    # Only fixed options and a validated single member can reach the parser.
    command = ["/usr/bin/bsdtar", *options[:1], f"/proc/self/fd/{fd}", *options[1:]]
    with (
        subprocess.Popen(  # noqa: S603
            command, pass_fds=(fd,), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
        ) as process,
        selectors.DefaultSelector() as selector,
    ):
        if process.stdout is None:
            msg = "Cabinet parser output is unavailable"
            raise FwupdError(msg)
        selector.register(process.stdout, selectors.EVENT_READ)
        output = bytearray()
        deadline = time.monotonic() + 30
        try:
            while selector.select(max(0, deadline - time.monotonic())):
                chunk = process.stdout.read1(MAX_MESSAGE + 1 - len(output))
                if not chunk:
                    if process.wait(timeout=max(0, deadline - time.monotonic())) == 0:
                        return bytes(output)
                    break
                output.extend(chunk)
                if len(output) > MAX_MESSAGE or time.monotonic() >= deadline:
                    break
        finally:
            if process.poll() is None:
                process.kill()
        msg = "Cabinet metadata could not be read within bounds"
        raise FwupdError(msg)


def _cabinet_release(fd: int) -> tuple[str, str]:
    names = _cabinet_output(fd, "-tf").decode("ascii").splitlines()
    metadata = [name for name in names if name.endswith(".metainfo.xml")]
    if (
        any(not CAB_MEMBER.fullmatch(name) or name in {".", ".."} for name in names)
        or len({name.lower() for name in names}) != len(names)
        or len(metadata) != 1
    ):
        msg = "Cabinet must contain one unambiguous component metadata member"
        raise FwupdError(msg)
    raw = _cabinet_output(fd, "-xOf", "--", metadata[0]).decode("utf-8")
    if "<!DOCTYPE" in raw or "<!ENTITY" in raw:
        msg = "Cabinet metadata declarations are ineligible"
        raise FwupdError(msg)
    try:
        component = ET.fromstring(raw)  # noqa: S314 -- UTF-8 text with DTDs and entities refused above.
    except ET.ParseError as error:
        msg = "Cabinet component metadata is invalid"
        raise FwupdError(msg) from error
    releases = component.findall(".//release")
    identifier = component.findtext("id")
    if (
        component.tag != "component"
        or component.get("type") != "firmware"
        or not identifier
        or len(releases) != 1
        or component.findall("releases/release") != releases
        or not releases[0].get("version")
    ):
        msg = "Cabinet does not name exactly one firmware component and release"
        raise FwupdError(msg)
    return identifier, releases[0].attrib["version"]


def _assert_cabinet(daemon: Daemon, fd: int, device: JSON, target: str, digest: str) -> None:
    identifier, version = _cabinet_release(fd)
    details = daemon.details(fd)
    if (
        len(details) != 1
        or details[0].get("DeviceId") != device["DeviceId"]
        or not set(device.get("Guid", [])).intersection(details[0].get("Guid", []))
    ):
        msg = "Cabinet does not describe one exact compatible component"
        raise FwupdError(msg)
    versioned = []
    for release in details[0].get("Releases", []):
        if set(release) <= {"Checksum", "RemoteId"} and digest in release.get("Checksum", []):
            continue
        versioned.append(release)
    if (
        version != target
        or len(versioned) != 1
        or versioned[0].get("Version") != target
        or versioned[0].get("AppstreamId") != identifier
    ):
        msg = "Cabinet target release differs from the approved release"
        raise FwupdError(msg)


def _apply_device(daemon: Daemon, request: JSON) -> JSON:
    devices = daemon.devices()
    device = _exact_device(request["component"], devices)
    _write_scope(device, devices)
    if _availability(device) or device.get("Version") != request["previousVersion"]:
        msg = "Approved device version or write prerequisites changed"
        raise FwupdError(msg)
    return device


def apply(daemon: Daemon, request: JSON) -> JSON:
    """Install only a currently applicable single-device, single-release cabinet."""
    device = _apply_device(daemon, request)
    target = request["targetVersion"]
    payload = request["payload"]
    matches = [
        release
        for release in daemon.releases(device["DeviceId"])
        if release.get("Version") == target
        and _release_pin(release) == payload
        and _activation(device, release) == request["activation"]
    ]
    if len(matches) != 1 or payload.get("kind") != "file" or not SHA.fullmatch(payload.get("sha256", "")):
        msg = "Approved release is no longer an exact applicable update"
        raise FwupdError(msg)
    with _sealed_cabinet(payload["sha256"]) as fd:
        _assert_cabinet(daemon, fd, device, target, payload["sha256"])
        current = _apply_device(daemon, request)
        if set(current.get("Guid", [])) != set(device.get("Guid", [])) or _flags(current) != _flags(device):
            msg = "fwupd device scope changed after cabinet inspection"
            raise FwupdError(msg)
        try:
            daemon.install(current["DeviceId"], fd)
        except (OSError, FwupdError) as error:
            return {
                "status": "unknown",
                "component": request["component"],
                "diagnostics": str(error)
                if isinstance(error, DaemonError)
                else "fwupd write acknowledgement unavailable",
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
        daemon = Daemon()
        result = (
            assess(daemon) if operation == "assess" else {"apply": apply, "verify": verify}[operation](daemon, request)
        )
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
