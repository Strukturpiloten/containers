"""Exercise fwupd device selection, local cabinet qualification and readback."""

from __future__ import annotations

import hashlib
import importlib.util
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
        self.writes = 0
        self.device_rows = [self.device, {"DeviceId": "b" * 40, "Version": "4", "Problems": ["require-ac-power"]}]
        self.target_lookup_error = None
        self.catalogue = [{"Version": "1"}]
        self.ambiguous_cabinet = False
        self.uncertain_write = False
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        cabinet = Path(directory.name) / "firmware"
        cabinet.write_bytes(FIRMWARE)
        payload = patch.object(provider, "PAYLOAD", cabinet)
        self.addCleanup(payload.stop)
        payload.start()
        listing = patch.object(provider, "_cabinet_release", return_value=("fixture.firmware", "2"))
        listing.start()
        self.addCleanup(listing.stop)

    def devices(self) -> list[dict]:
        """Return current simulated inventory."""
        return self.device_rows

    def releases(self, identifier: str, *, upgrades: bool = True) -> list[dict]:
        """Return releases or the selected typed error."""
        self.assertEqual(identifier, DEVICE)
        if not upgrades:
            return self.catalogue
        if self.target_lookup_error:
            method = "GetUpgrades"
            raise provider.DaemonError(method, self.target_lookup_error)
        return [self.release]

    def details(self, fd: int) -> list[dict]:
        """Return a versioned release and a separate container checksum record."""
        self.assertGreaterEqual(fd, 0)
        cabinet = {
            "DeviceId": DEVICE,
            "Guid": [GUID],
            "Releases": [
                {"Version": "2", "AppstreamId": "fixture.firmware"},
                {"Checksum": [DIGEST], "RemoteId": "fixture"},
            ],
        }
        return [cabinet, cabinet] if self.ambiguous_cabinet else [cabinet]

    def install(self, identifier: str, fd: int) -> None:
        """Record a request or return an uncertain acknowledgement."""
        self.assertEqual(identifier, DEVICE)
        self.assertGreaterEqual(fd, 0)
        self.writes += 1
        if self.uncertain_write:
            method = "Install"
            raise provider.DaemonError(method, "org.freedesktop.DBus.Error.NoReply")

    def test_assess_uefi_and_other_inventory_without_mutation(self) -> None:
        capsule, inhibited = provider.assess(self)["components"]
        self.assertEqual(capsule["updates"][0]["activation"], "reboot")
        self.assertEqual(capsule["updates"][0]["payload"], self.request["payload"])
        self.assertEqual(inhibited["status"], "assessment-failed")
        self.assertEqual(self.writes, 0)

    def test_apply_pinned_payload_and_read_running_version_after_activation(self) -> None:
        self.assertEqual(provider.apply(self, self.request)["status"], "write-accepted")
        self.assertEqual(provider.verify(self, self.request)["runningVersion"], "1")
        self.device["Version"] = "2"
        self.device["Flags"].append("needs-activation")
        self.assertEqual(provider.verify(self, self.request)["status"], "unavailable")
        self.device["Flags"].remove("needs-activation")
        self.assertEqual(provider.verify(self, self.request)["status"], "verified")
        self.assertEqual(self.writes, 1)

    def test_foreign_payload_and_ambiguous_cabinet_refused_before_invocation(self) -> None:
        self.ambiguous_cabinet = True
        with self.assertRaisesRegex(provider.FwupdError, "exact compatible component"):
            provider.apply(self, self.request)
        provider.PAYLOAD.write_bytes(b"different artifact")
        with self.assertRaisesRegex(provider.FwupdError, "checksum mismatch"):
            provider.apply(self, self.request)
        self.assertEqual(self.writes, 0)

    def test_timeout_after_daemon_invocation_has_unknown_outcome(self) -> None:
        self.uncertain_write = True
        self.assertEqual(provider.apply(self, self.request)["status"], "unknown")
        self.assertEqual(self.writes, 1)

    def test_inhibited_failed_lookup_current_and_unsupported_have_distinct_evidence(self) -> None:
        self.device_rows.append({"DeviceId": "c" * 40, "Flags": []})
        self.target_lookup_error = provider.NOTHING_TO_DO
        current, inhibited, unsupported = provider.assess(self)["components"]
        self.assertEqual(current["status"], "up-to-date")
        self.assertIn("inhibited", inhibited["diagnostics"])
        self.assertEqual(unsupported["status"], "unsupported")
        self.catalogue = [{"Version": "2", "Flags": ["is-upgrade", "blocked-approval"]}]
        self.assertEqual(provider.assess(self)["components"][0]["status"], "assessment-failed")
        self.target_lookup_error = "org.freedesktop.fwupd.Internal"
        failure = provider.assess(self)["components"][0]
        self.assertEqual(failure["status"], "assessment-failed")
        self.assertIn("org.freedesktop.fwupd.Internal", failure["diagnostics"])

    def test_composite_and_install_all_releases_refuse_without_invocation(self) -> None:
        self.device_rows[1]["CompositeId"] = DEVICE
        with self.assertRaisesRegex(provider.FwupdError, "composite"):
            provider.apply(self, self.request)
        self.assertEqual(provider.assess(self)["components"][0]["status"], "assessment-failed")
        self.device_rows[1].pop("CompositeId")
        self.device["Flags"].append("install-all-releases")
        with self.assertRaisesRegex(provider.FwupdError, "multi-release"):
            provider.apply(self, self.request)
        self.assertEqual(self.writes, 0)

    def test_readback_uses_stable_identity_across_pci_renumbering(self) -> None:
        self.device.update(PhysicalId="PCI_SLOT_NAME=0000:02:00.0", Version="2")
        result = provider.verify(self, self.request)
        self.assertEqual(result, {"status": "verified", "runningVersion": "2", "component": self.request["component"]})
        self.device_rows.append(self.device.copy())
        with self.assertRaisesRegex(provider.FwupdError, "ambiguous"):
            provider.verify(self, self.request)
        self.device_rows.pop()
        self.device["DeviceId"] = "e" * 40
        with self.assertRaisesRegex(provider.FwupdError, "unavailable"):
            provider.verify(self, self.request)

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
            self.assertEqual(provider.assess(self)["components"][0]["matchKeys"], ["pci:0000:01:00.0"])
            Path(directory, "0000:02:00.0", "subsystem_device").write_text("0xf012")
            self.assertEqual(provider.assess(self)["components"][0]["matchKeys"], [])


class CabinetScopeTests(unittest.TestCase):
    def test_multiple_releases_and_ambiguous_members_are_ineligible(self) -> None:
        listing = b"device.metainfo.xml\nfirmware.bin\n"
        component = (
            b'<component type="firmware"><id>fixture.firmware</id><releases>'
            b'<release version="2"/><release version="3"/></releases></component>'
        )
        with (
            patch.object(provider, "_cabinet_output", side_effect=[listing, component]),
            self.assertRaisesRegex(provider.FwupdError, "exactly one firmware component and release"),
        ):
            provider._cabinet_release(0)
        with (
            patch.object(provider, "_cabinet_output", return_value=listing + b"DEVICE.METAINFO.XML\n"),
            self.assertRaisesRegex(provider.FwupdError, "unambiguous component metadata"),
        ):
            provider._cabinet_release(0)
