"""Protect the historical upstream fixture identity independently of maintained Docker 29."""

from __future__ import annotations

import configparser
import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import yaml

from scripts import container_engine as engine
from scripts import runtime_docker_pids as pids
from scripts.runtime_tests import ProbeError, RuntimeContext

ROOT = Path(__file__).resolve().parents[1]
IMAGE = ROOT / "images/docker/docker-29-8-1-conformance-rootless"
PAYLOAD = ROOT / "images/docker/conformance/29.8.1/payload.yaml"


class UpstreamConformanceTests(unittest.TestCase):
    def test_manager_default_payload_and_installation(self) -> None:
        dropin = IMAGE / "90-dockerlens-pids-leaf.conf"
        self.assertEqual(dropin.read_bytes(), b"[Manager]\nDefaultTasksMax=infinity\n")
        self.assertEqual(
            hashlib.sha256(dropin.read_bytes()).hexdigest(),
            "bb59bb9307583a3fa94e58bbdb8129a715f6a5a115efaf94fe2052bb735f69ec",
        )
        recipe = (IMAGE / "Containerfile").read_text()
        self.assertIn("COPY --chown=0:0 --chmod=0644", recipe)
        self.assertIn("/etc/systemd/user.conf.d/90-dockerlens-pids-leaf.conf", recipe)
        self.assertNotIn("user-1000.slice.d", recipe)

    def test_fixture_test_input_selects_only_its_image(self) -> None:
        images = engine._load_images()
        for path in (
            "tests/test_docker_upstream_conformance.py",
            "scripts/runtime_docker_pids.py",
            str((IMAGE / "90-dockerlens-pids-leaf.conf").relative_to(ROOT)),
        ):
            with self.subTest(path=path), patch.object(engine, "_changed_files", return_value=[path]):
                selected = engine._selected_images(
                    images, engine.PlanOptions("push", "main", "main", "before", "after", None)
                )[0]
                self.assertEqual(selected, {"docker-29-8-1-conformance-rootless"})

    def test_shared_hook_selects_both_fixtures_without_global_publication(self) -> None:
        with patch.object(engine, "_changed_files", return_value=["scripts/runtime_docker_conformance.py"]):
            selected = engine._selected_images(
                engine._load_images(), engine.PlanOptions("push", "main", "main", "before", "after", None)
            )[0]
        self.assertEqual(selected, {"docker-29-8-1-conformance-rootless", "docker-debian-11-conformance-rootless"})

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


class PidsEvidenceTests(unittest.TestCase):
    def held_readback(  # noqa: PLR0913 - independent evidence fault controls.
        self,
        *,
        maximum: str = "max",
        manager: str = "infinity",
        tasks: str = "infinity",
        wrong_join: bool = False,
        root_cap: str | None = "512",
        intermediate_cap: str | None = "512",
        failed_cap: str | None = None,
    ) -> subprocess.CompletedProcess[str]:
        identity = "c" * 64
        path = f"/user.slice/user-1000.slice/user@1000.service/user.slice/docker-{identity}.scope"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            proc = root / "proc/123"
            proc.mkdir(parents=True)
            (proc / "cgroup").write_text(f"0::{path}\n")
            cgroup = root / "cgroup"
            leaf = cgroup / path.lstrip("/")
            leaf.mkdir(parents=True)
            parent = leaf
            while True:
                (parent / "pids.max").write_text("512\n")
                if parent == cgroup:
                    break
                parent = parent.parent
            (leaf / "pids.max").write_text(maximum + "\n")
            if root_cap is None:
                (cgroup / "pids.max").unlink()
            else:
                (cgroup / "pids.max").write_text(root_cap + "\n")
            intermediate_file = leaf.parent / "pids.max"
            if intermediate_cap is None:
                intermediate_file.unlink()
            else:
                intermediate_file.write_text(intermediate_cap + "\n")
            (leaf / "pids.current").write_text("1\n")
            (leaf / "cgroup.procs").write_text("123\n")
            runuser = root / "runuser"
            runuser.write_text(
                '#!/bin/sh\ncase "$*" in\n'
                ' *DefaultTasksMax*) echo "$MANAGER" ;;\n'
                ' *ControlGroup*) echo "$JOINED" ;;\n'
                ' *TasksMax*) echo "$TASKS" ;;\nesac\n'
            )
            runuser.chmod(0o755)
            if failed_cap is not None:
                cat = root / "cat"
                cat.write_text('#!/bin/sh\n[ "$1" != "$FAILED_CAP" ] || exit 1\nexec /bin/cat "$@"\n')
                cat.chmod(0o755)
            script = pids.READ_HELD.replace("/proc/", str(root / "proc") + "/")
            script = script.replace("/sys/fs/cgroup", str(cgroup))
            return subprocess.run(  # noqa: S603 - fixed shell with isolated fixture paths.
                ["/bin/sh", "-euc", script, "--", "123", identity, "max"],
                env={
                    **os.environ,
                    "PATH": f"{root}:/usr/bin:/bin",
                    "MANAGER": manager,
                    "TASKS": tasks,
                    "JOINED": path + "/wrong" if wrong_join else path,
                    "FAILED_CAP": str(cgroup / "pids.max" if failed_cap == "root" else intermediate_file),
                },
                capture_output=True,
                text=True,
                check=False,
            )

    def test_live_shell_rejects_old_leaf_and_unjoined_or_incomplete_state(self) -> None:
        for changes in ({"maximum": "76"}, {"manager": "76"}, {"tasks": "76"}, {"wrong_join": True}):
            with self.subTest(changes=changes):
                self.assertNotEqual(self.held_readback(**changes).returncode, 0)
        result = self.held_readback()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("manager=infinity tasks=infinity leaf=max", result.stdout)
        self.assertIn("pids.max=512", result.stdout)

    def test_hierarchy_root_absence_and_visible_caps_are_recorded(self) -> None:
        for cap in (None, "512", "max", "0"):
            with self.subTest(root_cap=cap):
                result = self.held_readback(root_cap=cap)
                self.assertEqual(result.returncode, 0, result.stderr)
                root_row = result.stdout.splitlines()[-1]
                expected = "pids.max=absent hierarchy-root" if cap is None else f"pids.max={cap}"
                self.assertTrue(root_row.endswith(expected), root_row)
                self.assertIn("pids.max=512", result.stdout.splitlines()[-2])

    def test_missing_unreadable_or_malformed_intermediate_caps_refuse(self) -> None:
        for cap in (None, "", "infinity", "-1", "512 64", "512\n64", "max\n512"):
            with self.subTest(intermediate_cap=cap):
                result = self.held_readback(intermediate_cap=cap)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(any(row.startswith("ancestor ") for row in result.stdout.splitlines()))
        result = self.held_readback(failed_cap="intermediate")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(any(row.startswith("ancestor ") for row in result.stdout.splitlines()))

    def test_malformed_visible_root_caps_refuse(self) -> None:
        for cap in ("", "infinity", "-1", "512 64", "max\n512"):
            with self.subTest(root_cap=cap):
                result = self.held_readback(root_cap=cap)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("hierarchy-root", result.stdout)
        result = self.held_readback(failed_cap="root")
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("hierarchy-root", result.stdout)

    def test_numeric_and_unlimited_intermediate_caps_are_recorded(self) -> None:
        for cap in ("0", "64", "max"):
            with self.subTest(intermediate_cap=cap):
                result = self.held_readback(intermediate_cap=cap)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue(result.stdout.splitlines()[1].endswith(f"pids.max={cap}"), result.stdout)

    def test_pid_controls_require_actual_effects_and_cleanup(self) -> None:
        for limit, acquired, refused, events in (
            (None, 32, 0, 0),
            ("-1", 32, 0, 0),
            ("16", 15, 1, 1),
            ("64", 32, 0, 0),
        ):
            maximum = limit if limit in {"16", "64"} else "max"
            facts = (
                f"ready-childless\npids limit={maximum} acquired={acquired} refused={refused} "
                f"local-events={events} reuse=1"
            )
            for output, passes in (
                (facts, True),
                (facts.replace("reuse=1", "reuse=0"), False),
                (facts.replace(f"acquired={acquired}", "acquired=14"), False),
                (facts.replace(f"local-events={events}", f"local-events={1 - events}"), False),
            ):
                with self.subTest(limit=limit, output=output):
                    ctx = Mock(spec=RuntimeContext)
                    configured = None if limit in {None, "-1"} else int(limit)
                    with patch.object(
                        pids,
                        "_user",
                        side_effect=[
                            "c" * 64,
                            "ready-childless",
                            json.dumps([configured, 123]),
                            "",
                            "0",
                            output,
                            "",
                            "",
                        ],
                    ) as user:
                        if passes:
                            pids._case(ctx, "outer", "image", "control", limit)
                        else:
                            with self.assertRaisesRegex(ProbeError, "lacks exact acquisition"):
                                pids._case(ctx, "outer", "image", "control", limit)
                    self.assertEqual(user.call_args.args[2], "verify PID control cleanup (control)")
                    self.assertIn(pids.READ_HELD, ctx.exec.call_args.args)

    def test_pinned_cli_inspect_readback_and_distinct_request_argv(self) -> None:
        for limit in (None, "-1", "16", "64"):
            for configured in (None, 0, -1, 16, 64, "-1", "16", "64", False, True, -1.0, 16.0, 64.0):
                with self.subTest(limit=limit, configured=configured):
                    matches = (
                        configured is None
                        if limit in {None, "-1"}
                        else (type(configured) is int and configured == int(limit))
                    )
                    maximum = limit if limit in {"16", "64"} else "max"
                    finite = limit == "16"
                    facts = (
                        f"ready-childless\npids limit={maximum} acquired={15 if finite else 32} "
                        f"refused={int(finite)} local-events={int(finite)} reuse=1"
                    )
                    answers = ["c" * 64, "ready-childless", json.dumps([configured, 123])]
                    if matches:
                        answers += ["", "0", facts]
                    answers += ["", ""]
                    ctx = Mock(spec=RuntimeContext)
                    with patch.object(pids, "_user", side_effect=answers) as user:
                        if matches:
                            pids._case(ctx, "outer", "image", "control", limit)
                        else:
                            with self.assertRaisesRegex(ProbeError, "configured state or worker mismatch"):
                                pids._case(ctx, "outer", "image", "control", limit)
                            ctx.exec.assert_not_called()
                    command = user.call_args_list[0].args[3:]
                    if limit is None:
                        self.assertNotIn("--pids-limit", command)
                    else:
                        self.assertEqual(command[command.index("--pids-limit") + 1], limit)
                    self.assertEqual(user.call_args_list[-2].args[2], "remove owned PID control (control)")
                    self.assertEqual(user.call_args.args[2], "verify PID control cleanup (control)")

    def test_configured_success_still_requires_positive_integer_worker_pid(self) -> None:
        for limit in (None, "-1", "16", "64"):
            for pid in (None, 0, -1, "123", True, False, 123.0):
                with self.subTest(limit=limit, pid=pid):
                    configured = None if limit in {None, "-1"} else int(limit)
                    ctx = Mock(spec=RuntimeContext)
                    with (
                        patch.object(
                            pids,
                            "_user",
                            side_effect=["c" * 64, "ready-childless", json.dumps([configured, pid]), "", ""],
                        ) as user,
                        self.assertRaisesRegex(ProbeError, "configured state or worker mismatch"),
                    ):
                        pids._case(ctx, "outer", "image", "control", limit)
                    ctx.exec.assert_not_called()
                    self.assertEqual(user.call_args.args[2], "verify PID control cleanup (control)")

    def test_all_live_controls_are_called(self) -> None:
        with patch.object(pids, "_case") as case:
            pids.verify_pids(Mock(), "outer", "image")
        self.assertEqual(
            [entry.args[-2:] for entry in case.call_args_list],
            [("default", None), ("finite16", "16"), ("finite64", "64"), ("unlimited", "-1")],
        )


if __name__ == "__main__":
    unittest.main()
