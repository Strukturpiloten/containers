"""Exercise fwupd device selection, local cabinet qualification and readback."""

from __future__ import annotations

import hashlib
import importlib.util
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

PROVIDER = Path(__file__).resolve().parents[1] / "images/hardware/strukturbo-firmware-fwupd/provider.py"
SPEC = importlib.util.spec_from_file_location("fwupd_provider", PROVIDER)
if SPEC is None or SPEC.loader is None:
    msg = "fwupd provider fixture unavailable"
    raise OSError(msg)
provider = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(provider)

DEVICE = "a" * 40
FIRMWARE = b"disposable cabinet fixture"
DIGEST = hashlib.sha256(FIRMWARE).hexdigest()
GUID = "d4c6721f-131f-57b1-b0dd-da9accba099f"


class FwupdProviderTests(unittest.TestCase):
    def setUp(self) -> None:
        self.device = {
            "DeviceId": DEVICE,
            "Version": "1",
            "Guid": [GUID],
            "Flags": ["updatable", "supported"],
            "Plugin": "uefi_capsule",
            "PhysicalId": "PCI_SLOT_NAME=0000:01:00.0",
        }
        self.release = {
            "Version": "2",
            "Checksum": [DIGEST],
            "Locations": [f"https://firmware.example/{DIGEST}-fixture.cab"],
        }
        self.request = {
            "component": {"id": "fwupd:" + DEVICE, "matchKeys": ["pci:0000:01:00.0"]},
            "previousVersion": "1",
            "targetVersion": "2",
            "activation": "reboot",
            "requires": [],
            "payload": {"kind": "file", "reference": "fwupd-sha256-" + DIGEST, "sha256": DIGEST},
        }
        self.commands: list[tuple[str, ...]] = []
        self.writes = 0
        self.ambiguous_cabinet = False
        self.uncertain_write = False
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        cabinet = Path(directory.name) / "firmware"
        cabinet.write_bytes(FIRMWARE)
        payload = patch.object(provider, "PAYLOAD", cabinet)
        self.addCleanup(payload.stop)
        payload.start()
        tool = patch.object(provider, "fwupd", self.fwupd)
        self.addCleanup(tool.stop)
        tool.start()

    def fwupd(self, command: str, *args: str, **options: bool) -> dict:
        """Return deterministic device and cabinet data from a disposable daemon."""
        self.commands.append((command, *args))
        if command == "get-devices":
            return {"Devices": [self.device, {"DeviceId": "b" * 40, "Version": "4", "Problems": ["require-ac-power"]}]}
        if command == "get-updates":
            self.assertEqual(args, (DEVICE,))
            return {"Devices": [{"DeviceId": DEVICE, "Releases": [self.release]}]}
        if command == "get-details":
            cabinet = {"Guid": [GUID], "Releases": [{"Version": "2"}]}
            return {"Devices": [cabinet, cabinet] if self.ambiguous_cabinet else [cabinet]}
        self.assertEqual(command, "local-install")
        self.assertEqual(args, (str(provider.PAYLOAD), DEVICE))
        self.assertTrue(options["install"])
        self.writes += 1
        if self.uncertain_write:
            raise subprocess.TimeoutExpired(command, 900)
        return {}

    def test_assess_uefi_and_other_inventory_without_mutation(self) -> None:
        capsule, inhibited = provider.assess()["components"]
        self.assertEqual(capsule["updates"][0]["activation"], "reboot")
        self.assertEqual(capsule["updates"][0]["payload"], self.request["payload"])
        self.assertEqual(inhibited["status"], "unsupported")
        self.assertEqual(self.writes, 0)

    def test_apply_pinned_payload_and_read_running_version_after_activation(self) -> None:
        self.assertEqual(provider.apply(self.request)["status"], "write-accepted")
        self.assertEqual(provider.verify(self.request)["runningVersion"], "1")
        self.device["Version"] = "2"
        self.device["Flags"].append("needs-activation")
        self.assertEqual(provider.verify(self.request)["status"], "unavailable")
        self.device["Flags"].remove("needs-activation")
        self.assertEqual(provider.verify(self.request)["status"], "verified")
        self.assertEqual(self.writes, 1)

    def test_foreign_payload_and_ambiguous_cabinet_refused_before_invocation(self) -> None:
        self.ambiguous_cabinet = True
        with self.assertRaisesRegex(provider.FwupdError, "exact compatible component"):
            provider.apply(self.request)
        provider.PAYLOAD.write_bytes(b"different artifact")
        with self.assertRaisesRegex(provider.FwupdError, "checksum mismatch"):
            provider.apply(self.request)
        self.assertEqual(self.writes, 0)

    def test_timeout_after_daemon_invocation_has_unknown_outcome(self) -> None:
        self.uncertain_write = True
        self.assertEqual(provider.apply(self.request)["status"], "unknown")
        self.assertEqual(self.writes, 1)

    def test_fwupd_pci_instance_id_requires_unique_full_sysfs_match(self) -> None:
        with tempfile.TemporaryDirectory() as directory, patch.object(provider, "PCI_DEVICES", Path(directory)):
            self.device.pop("PhysicalId")
            self.device["InstanceIds"] = [r"PCI\VEN_15B3&DEV_1003&SUBSYS_15B3F012", r"PCI\VEN_15B3&DEV_1003"]
            for name in ("0000:01:00.0", "0000:02:00.0"):
                path = Path(directory, name)
                path.mkdir()
                for field, value in {
                    "vendor": "0x15b3",
                    "device": "0x1003",
                    "subsystem_vendor": "0x15b3",
                    "subsystem_device": "0xf012" if name == "0000:01:00.0" else "0xf013",
                }.items():
                    (path / field).write_text(value)
            self.assertEqual(provider.assess()["components"][0]["matchKeys"], ["pci:0000:01:00.0"])
            Path(directory, "0000:02:00.0", "subsystem_device").write_text("0xf012")
            self.assertEqual(provider.assess()["components"][0]["matchKeys"], [])
