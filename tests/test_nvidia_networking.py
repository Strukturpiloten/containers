"""Synthetic NVIDIA provider workflows with a pinned signed fixture."""

import copy
import errno
import fcntl
import hashlib
import importlib.util
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

MODULE = Path(__file__).resolve().parents[1] / "images/hardware/nvidia-networking/provider.py"
SPEC = importlib.util.spec_from_file_location("nvidia_provider", MODULE)
provider = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(provider)

IMAGE = b"synthetic NIC firmware"
TARGET = "2.9.0"
PREVIOUS = "2.1.0"
PSID = "Fixture_001"


def vpd(**fields: str) -> bytes:
    """Encode the fixture PCI VPD read-only resource."""
    contents = b"".join(key.encode() + bytes([len(value)]) + value.encode() for key, value in fields.items())
    return b"\x90" + len(contents).to_bytes(2, "little") + contents + b"\x78"


class NvidiaSnapshotTest(unittest.TestCase):
    def test_kernel_enforces_immutability_without_python_seal_constants(self) -> None:
        with patch.dict(vars(fcntl)):
            for name in ("F_ADD_SEALS", "F_GET_SEALS", "F_SEAL_SEAL", "F_SEAL_SHRINK", "F_SEAL_GROW", "F_SEAL_WRITE"):
                vars(fcntl).pop(name, None)
            with provider.sealed(IMAGE) as (path, fd):
                with self.assertRaises(PermissionError):
                    os.pwrite(fd, b"x", 0)
                for size in (0, len(IMAGE) + 1):
                    with self.assertRaises(PermissionError):
                        os.ftruncate(fd, size)
                self.assertEqual(Path(path).read_bytes(), IMAGE)

    def test_does_not_expose_snapshot_if_kernel_refuses_sealing(self) -> None:
        with (
            patch.object(fcntl, "fcntl", side_effect=OSError(errno.EINVAL, "unsupported")),
            self.assertRaisesRegex(provider.RefusalError, "Cannot enforce immutable firmware snapshot seals"),
            provider.sealed(IMAGE),
        ):
            self.fail("Unsealed snapshot was exposed")

    def test_does_not_expose_snapshot_without_all_seals_in_readback(self) -> None:
        with (
            patch.object(fcntl, "fcntl", side_effect=[0, 0]),
            self.assertRaisesRegex(provider.RefusalError, "Kernel did not report all required"),
            provider.sealed(IMAGE),
        ):
            self.fail("Snapshot with incomplete seals was exposed")


class NvidiaProviderTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        pci = self.root / "pci"
        pci.mkdir()
        self.device = pci / "0000:03:00.0"
        self.rdma = self.device / "infiniband/mlx4_fixture"
        (self.rdma / "ports/1").mkdir(parents=True)
        (self.rdma / "ports/2").mkdir()
        for key, value in {
            "vendor": "0x15b3",
            "device": "0x1003",
            "subsystem_vendor": "0x15b3",
            "subsystem_device": "0xf012",
        }.items():
            (self.device / key).write_text(value)
        (self.device / "vpd").write_bytes(vpd(SN="fixture-serial", PN="FIXTURE-BOARD", EC="A5"))
        (self.rdma / "board_id").write_text(PSID)
        (self.rdma / "fw_ver").write_text(PREVIOUS)
        for port in (1, 2):
            (self.rdma / f"ports/{port}/link_layer").write_text("Ethernet")
        payload = self.root / "firmware"
        payload.write_bytes(IMAGE)
        self.entry = {
            "provider": provider.NAME,
            "targetVersion": TARGET,
            "payload": {
                "kind": "file",
                "reference": "fixture-upgrade",
                "sha256": hashlib.sha256(IMAGE).hexdigest(),
                "bytes": len(IMAGE),
            },
            "match": {
                "model": "FIXTURE-BOARD",
                "boardRevisions": ["A5"],
                "pci": "15b3:1003",
                "subsystem": "15b3:f012",
                "psid": PSID,
                "personality": ["ethernet", "ethernet"],
                "flintDeviceId": "4099",
                "imageType": "FS2",
            },
            "qualification": {
                "mode": "write-qualified",
                "activation": "reboot",
                "evidence": ["synthetic-qualification"],
                "fromVersions": [PREVIOUS],
            },
        }
        self.catalog = self.root / "catalog.json"
        self.key = self.root / "public.pem"
        self.digest = self.root / "catalog.sha256"
        self.signature = self.root / "catalog.sig"
        self.payload = payload
        views = patch.multiple(
            provider,
            PCI=pci,
            PAYLOAD=payload,
            CATALOG=self.catalog,
            CATALOG_SIGNATURE=self.signature,
            CATALOG_KEY=self.key,
            CATALOG_DIGEST=self.digest,
        )
        views.start()
        self.addCleanup(views.stop)
        self.tool = patch.object(provider, "check_tool")
        self.tool.start()
        self.addCleanup(self.tool.stop)
        self.calls = []
        self.burn_status = 0
        self.flash = PREVIOUS
        self.image_psid = PSID
        self.valid_image = True
        fake = patch.object(provider, "flint", side_effect=self.fake_flint)
        fake.start()
        self.addCleanup(fake.stop)
        self.sign()
        component = provider.identity(self.device)
        self.request = {
            "schemaVersion": provider.SCHEMA,
            "component": {key: component[key] for key in ("id", "matchKeys", "serial", "model", "subsystem", "psid")},
            "previousVersion": PREVIOUS,
            "targetVersion": TARGET,
            "payload": {key: self.entry["payload"][key] for key in ("kind", "reference", "sha256")},
            "activation": "reboot",
            "requires": [],
        }

    def sign(self) -> None:
        private = self.root / "secret.pem"
        if not private.exists():
            subprocess.run(  # noqa: S603 -- Fixed OpenSSL command with private test paths.
                ["/usr/bin/openssl", "genpkey", "-algorithm", "ED25519", "-out", private], check=True
            )
            subprocess.run(  # noqa: S603 -- Fixed OpenSSL command with private test paths.
                ["/usr/bin/openssl", "pkey", "-in", private, "-pubout", "-out", self.key], check=True
            )
        self.catalog.write_text(json.dumps({"schemaVersion": provider.CATALOG_SCHEMA, "entries": [self.entry]}))
        self.digest.write_text(hashlib.sha256(self.catalog.read_bytes()).hexdigest())
        subprocess.run(  # noqa: S603 -- Fixed OpenSSL command with private test paths.
            [
                "/usr/bin/openssl",
                "pkeyutl",
                "-sign",
                "-rawin",
                "-inkey",
                private,
                "-in",
                self.catalog,
                "-out",
                self.signature,
            ],
            check=True,
        )

    def fake_flint(
        self,
        *args: str,
        fd: int | None = None,
        timeout: int = 25,  # noqa: ARG002 -- Same call shape as Flint.
    ) -> subprocess.CompletedProcess[str]:
        self.calls.append(args)
        if "-i" in args:
            self.assertEqual(Path(args[args.index("-i") + 1]).read_bytes(), IMAGE)
            self.assertIsNotNone(fd)
        command = args[-1]
        if command == "burn":
            self.assertEqual(args[:2], ("-d", "0000:03:00.0"))
            self.assertEqual(args[-2], "-y")
            return subprocess.CompletedProcess(args, self.burn_status, "", "")
        if command == "verify":
            output = "FW image verification succeeded." if self.valid_image else "Invalid CRC"
            return subprocess.CompletedProcess(args, 0, output, "")
        image = args[0] == "-i"
        output = f"PSID: {self.image_psid if image else PSID}\nFW Version: {TARGET if image else self.flash}\n"
        return subprocess.CompletedProcess(args, 0, output + "Device ID: 4099\nImage type: FS2\n", "")

    def assessment(self) -> provider.JSONObject:
        return provider.handle("assess", {"schemaVersion": provider.SCHEMA})["components"][0]

    def test_assess_apply_pending_and_post_restart_running_version(self) -> None:
        observed = self.assessment()
        self.assertEqual(observed["status"], "update-available")
        self.assertEqual(observed["matchKeys"], ["pci:0000:03:00.0"])
        self.assertEqual(observed["updates"][0]["activation"], "reboot")
        self.assertEqual(provider.handle("apply", self.request)["status"], "write-accepted")
        self.flash = TARGET
        self.assertEqual(
            provider.handle("verify", self.request),
            {"status": "not-at-target", "runningVersion": PREVIOUS, "component": self.request["component"]},
        )
        with self.assertRaisesRegex(provider.RefusalError, "flash identity"):
            provider.handle("apply", self.request)
        self.assertEqual(sum(args[-1] == "burn" for args in self.calls), 1)
        (self.rdma / "fw_ver").write_text(TARGET)
        self.device.rename(self.device.with_name("0000:04:00.0"))
        self.assertEqual(
            provider.handle("verify", self.request),
            {"status": "verified", "runningVersion": TARGET, "component": self.request["component"]},
        )
        self.assertEqual(self.assessment()["status"], "up-to-date")
        with self.assertRaisesRegex(provider.RefusalError, "predecessor"):
            provider.handle("apply", self.request)

    def test_catalog_read_only_and_wrong_predecessor_do_not_enable_write(self) -> None:
        for mutation in (
            {"mode": "image-only", "activation": None},
            {"mode": "write-qualified", "activation": "reboot", "fromVersions": ["2.0.0"]},
        ):
            with self.subTest(mode=mutation):
                self.entry["qualification"].update(mutation)
                self.sign()
                observed = self.assessment()
                self.assertTrue(json.loads(observed["diagnostics"])["candidate"]["imageVerified"])
                expected = (
                    "write-path-unqualified"
                    if mutation.get("mode") == "image-only"
                    else "unsupported-direct-transition"
                )
                self.assertEqual(json.loads(observed["diagnostics"])["reason"], expected)
                self.assertEqual(observed["updates"], [])
                with self.assertRaisesRegex(provider.RefusalError, "No exact write-qualified"):
                    provider.handle("apply", self.request)
        self.assertFalse(any(args[-1] == "burn" for args in self.calls))

    def test_wrong_psid_oem_revision_and_personality_refuse(self) -> None:
        original = copy.deepcopy(self.entry)
        for field, replacement in (
            ("psid", "Other_PSID"),
            ("subsystem", "15b3:f023"),
            ("boardRevisions", ["B1"]),
            ("personality", ["ethernet", "infiniband"]),
        ):
            with self.subTest(field=field):
                self.entry = copy.deepcopy(original)
                self.entry["match"][field] = replacement
                self.sign()
                self.assertEqual(json.loads(self.assessment()["diagnostics"])["reason"], "no-exact-catalog-match")
                with self.assertRaisesRegex(provider.RefusalError, "No exact write-qualified"):
                    provider.handle("apply", self.request)
        self.assertEqual(self.calls, [])

    def test_wrong_bytes_image_identity_or_integrity_refuse(self) -> None:
        self.payload.write_bytes(b"wrong image")
        with self.assertRaisesRegex(provider.RefusalError, "do not match"):
            provider.handle("apply", self.request)
        self.payload.write_bytes(IMAGE)
        self.image_psid = "Different_001"
        with self.assertRaisesRegex(provider.RefusalError, "image identity"):
            provider.handle("apply", self.request)
        self.image_psid = PSID
        self.valid_image = False
        with self.assertRaisesRegex(provider.RefusalError, "did not verify"):
            provider.handle("apply", self.request)
        self.assertFalse(any(args[-1] == "burn" for args in self.calls))

    def test_signature_and_stable_identity_refuse(self) -> None:
        self.catalog.write_bytes(self.catalog.read_bytes() + b" ")
        with self.assertRaisesRegex(provider.RefusalError, "independently pinned"):
            provider.handle("apply", self.request)
        self.digest.write_text(hashlib.sha256(self.catalog.read_bytes()).hexdigest())
        with self.assertRaisesRegex(provider.RefusalError, "signature did not verify"):
            provider.handle("apply", self.request)
        self.sign()
        (self.device / "vpd").write_bytes(vpd(SN="other-fixture", PN="FIXTURE-BOARD", EC="A5"))
        with self.assertRaisesRegex(provider.RefusalError, "absent or ambiguous"):
            provider.handle("apply", self.request)
        self.assertEqual(provider.handle("verify", self.request), {"status": "unavailable", "runningVersion": None})
        self.assertEqual(self.calls, [])

    def test_uncertain_vendor_exit_stays_unverified(self) -> None:
        self.burn_status = 7
        self.assertEqual(provider.handle("apply", self.request)["status"], "unknown")
        self.assertEqual(
            provider.handle("verify", self.request),
            {"status": "not-at-target", "runningVersion": PREVIOUS, "component": self.request["component"]},
        )

    def test_strict_wire_fields_for_actionable_and_unavailable_identity(self) -> None:
        required = {"id", "matchKeys", "runningVersion", "status", "updates", "diagnostics"}
        row = self.assessment()
        self.assertTrue(row["id"].startswith("nvidia-networking:"))
        self.assertEqual(set(row), required | {"serial", "model", "subsystem", "psid"})
        self.assertEqual(row["status"], "update-available")
        self.assertEqual(json.loads(row["diagnostics"])["personality"], ["ethernet", "ethernet"])
        (self.device / "vpd").write_bytes(vpd(PN="FIXTURE-BOARD", EC="A5"))
        row = self.assessment()
        self.assertTrue(row["id"].startswith("nvidia-networking:"))
        self.assertEqual(set(row), required)
        self.assertEqual(row["status"], "assessment-failed")
        self.assertEqual(row["updates"], [])

    def test_ordering_refuses_downgrade_and_recognizes_numeric_equality(self) -> None:
        for version, status, reason in (
            ("2.10.0", "unsupported", "newer-installed"),
            ("02.09.00", "up-to-date", None),
            ("2.2.0", "unsupported", "unsupported-direct-transition"),
        ):
            with self.subTest(version=version):
                (self.rdma / "fw_ver").write_text(version)
                row = self.assessment()
                self.assertEqual(row["status"], status)
                self.assertEqual(json.loads(row["diagnostics"]).get("reason"), reason)
                self.assertEqual(row["updates"], [])
        self.assertFalse(any(args[-1] == "burn" for args in self.calls))
        self.entry["qualification"]["fromVersions"] = ["2.10.0"]
        self.sign()
        with self.assertRaisesRegex(provider.RefusalError, "predecessors must be older"):
            self.assessment()

    def test_verify_does_not_echo_unmatched_or_duplicate_stable_identity(self) -> None:
        duplicate = self.device.parent / "0000:05:00.0"
        import shutil  # noqa: PLC0415 -- Only the duplicate-inventory fixture needs a tree copy.

        shutil.copytree(self.device, duplicate)
        self.assertEqual(provider.handle("verify", self.request), {"status": "unavailable", "runningVersion": None})
