"""Protect the historical upstream fixture identity independently of maintained Docker 29."""

from __future__ import annotations

import configparser
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
IMAGE = ROOT / "images/docker/docker-29-8-1-conformance-rootless"
PAYLOAD = ROOT / "images/docker/conformance/29.8.1/payload.yaml"


class UpstreamConformanceTests(unittest.TestCase):
    def test_exact_historical_archives_and_component_sources(self) -> None:
        payload = yaml.safe_load(PAYLOAD.read_text())
        self.assertEqual(payload["build"]["args"]["ENGINE_VERSION"], "29.8.1")
        self.assertEqual(payload["build"]["architectures"], ["amd64", "arm64"])
        self.assertEqual(
            payload["build"]["architectureArgs"],
            {
                "amd64": {
                    "DOCKER_ARCH": "x86_64",
                    "ENGINE_SHA256": "d8db66739d2e28d4933786d73e918d9be643a67fbd835db1bf740d650a259e70",
                    "ROOTLESS_SHA256": "8f1ed16fc6913241e599af6234a7f30502bde6e73bebbbc7176b17802d967d49",
                },
                "arm64": {
                    "DOCKER_ARCH": "aarch64",
                    "ENGINE_SHA256": "667395fbffab52901b80181dfbb39ea76da2fbd7642c4fbddd24e42146b07b48",
                    "ROOTLESS_SHA256": "3890bed82dc432e9fed7e52efcc18bb82647cd7beae45b03e9e2a2f6c3282c66",
                },
            },
        )
        provenance = payload["provenance"]
        self.assertEqual(provenance["engine"], "29.8.1")
        self.assertEqual(provenance["cli"], "29.8.1")
        self.assertEqual(
            provenance["sourceRevision"],
            {
                "dockerd": "464cd50",
                "cli": "4a63305",
                "containerd": "1294c24a7da8e5a793ed378161673abe94118892",
                "runc": "8f2685a",
            },
        )

    def test_image_selects_frozen_payload_with_normal_user_service(self) -> None:
        image = yaml.safe_load((IMAGE / "container.yaml").read_text())
        self.assertEqual(image["version"], "v29.8.1")
        self.assertEqual(image["build"]["payload"], str(PAYLOAD.relative_to(ROOT)))
        self.assertEqual(image["build"]["architectures"], ["amd64", "arm64"])
        self.assertEqual(image["tests"]["docker"]["mode"], "rootless")
        self.assertEqual(image["tests"]["docker"]["launcher"], "systemd")
        service = configparser.ConfigParser(interpolation=None, strict=False)
        service.read(IMAGE / "docker.service")
        self.assertTrue(service.getboolean("Service", "Delegate"))
        self.assertEqual(service["Service"]["TasksMax"], "infinity")
        self.assertIn("--exec-opt native.cgroupdriver=systemd", service["Service"]["ExecStart"])
        self.assertIn("--host=unix:///dockerlens-native/docker.sock", service["Service"]["ExecStart"])


if __name__ == "__main__":
    unittest.main()
