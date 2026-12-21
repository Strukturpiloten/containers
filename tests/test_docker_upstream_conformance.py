"""Protect the historical upstream fixture identity independently of maintained Docker 29."""

from __future__ import annotations

import configparser
import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from itertools import product
from pathlib import Path
from unittest.mock import Mock, patch

import yaml

from scripts import container_engine as engine
from scripts import runtime_docker_pids as pids
from scripts.runtime_resource_budgets import IsolatedStoreDiskBudget, checkpoint_conformance_store
from scripts.runtime_tests import MAX_LOG, ProbeError, RuntimeContext

ROOT = Path(__file__).resolve().parents[1]
IMAGE = ROOT / "images/docker/docker-29-8-1-conformance-rootless"
PAYLOAD = ROOT / "images/docker/conformance/29.8.1/payload.yaml"
UPSTREAM = IMAGE.name
DEBIAN = "docker-debian-11-conformance-rootless"
PIDS_ID = "c" * 64
PIDS_IMAGE_ID = "sha256:" + "d" * 64
PIDS_SCOPE = f"/user.slice/user-1000.slice/user@1000.service/user.slice/docker-{PIDS_ID}.scope"
PIDS_LEAF_OBJECT = "31:2345"
PIDS_ROOT_OBJECT = "31:9876"
MAX_EFFECT = "ready-childless\npids limit=max acquired=32 refused=0 local-events=0 reuse=1"
EVENT_MODE = "events cgroup2 pids.events.local mount=rw,relatime super=rw,nsdelegate"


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

    def test_private_input_selects_only_its_image(self) -> None:
        images = engine._load_images()
        for path, name in (
            (f"images/docker/{UPSTREAM}/90-dockerlens-pids-leaf.conf", UPSTREAM),
            (f"images/docker/{DEBIAN}/90-dockerlens-pids-leaf.conf", DEBIAN),
            ("images/docker/conformance/debian.Containerfile", DEBIAN),
            ("tests/test_docker_debian11_conformance.py", DEBIAN),
        ):
            with self.subTest(path=path), patch.object(engine, "_changed_files", return_value=[path]):
                selected = engine._selected_images(
                    images, engine.PlanOptions("push", "main", "main", "before", "after", None)
                )[0]
                self.assertEqual(selected, {name})

    def test_shared_inputs_select_both_fixtures_without_global_publication(self) -> None:
        images = engine._load_images()
        for path in (
            "scripts/runtime_docker_conformance.py",
            "scripts/runtime_docker_pids.py",
            "scripts/runtime_resource_budgets.py",
            "tests/test_docker_conformance.py",
            "tests/test_docker_upstream_conformance.py",
            f"images/docker/{UPSTREAM}/pids-probe.c",
        ):
            with self.subTest(path=path), patch.object(engine, "_changed_files", return_value=[path]):
                selected = engine._selected_images(
                    images, engine.PlanOptions("push", "main", "main", "before", "after", None)
                )[0]
                self.assertEqual(selected, {UPSTREAM, DEBIAN})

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
    def setUp(self) -> None:
        checkpoint = patch.object(pids, "checkpoint_conformance_store")
        self.addCleanup(checkpoint.stop)
        self.checkpoint = checkpoint.start()

    def write_worker_counter(self, proc: Path, cgroup: Path, leaf: Path, fault: str) -> None:
        counter = leaf / "pids.events.local"
        worker_mount = proc / "root" / str(cgroup).lstrip("/")
        worker_mount.mkdir(parents=True)
        worker_counter = worker_mount / counter.name
        if fault != "missing":
            counter.write_text("max 0\n" if fault != "ambiguous-counter" else "max 0\nmax 1\n")
            if fault == "foreign-counter":
                worker_counter.write_text("max 0\n")
            else:
                worker_counter.hardlink_to(counter)
        mount_opts = "rw,relatime,pids_localevents" if fault == "mount-option" else "rw,relatime"
        super_opts = "rw,nsdelegate,pids_localevents" if fault == "super-option" else "rw,nsdelegate"
        fs = "cgroup" if fault == "legacy-fs" else "cgroup2"
        mount_row = f"12 11 0:31 / {cgroup} {mount_opts} - {fs} cgroup {super_opts}\n"
        if fault == "duplicate":
            mount_row += mount_row.replace("12 11", "13 11")
        if fault == "counter-overlay":
            mount_row += f"13 12 0:31 / {cgroup}/pids.events.local rw - cgroup2 cgroup rw\n"
        (proc / "mountinfo").write_text("" if fault == "missing-mount" else mount_row)
        stat = cgroup.parent / "stat"
        stat.write_text('#!/bin/sh\nif [ "$1" = -f ]; then echo 63677270; else exec /usr/bin/stat "$@"; fi\n')
        stat.chmod(0o755)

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
        debian: bool = False,
        uid_cap: str = "168",
        user_manager_cap: str = "max",
        changed_generation: bool = False,
        drift_uid: bool = False,
        drift_service: str = "",
        event_fault: str = "",
    ) -> subprocess.CompletedProcess[str]:
        path = PIDS_SCOPE
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            proc = root / "proc/123"
            proc.mkdir(parents=True)
            (proc / "cgroup").write_text(f"0::{path}\n")
            (proc / "stat").write_text("123 (worker ) with spaces) S " + "0 " * 18 + "100\n")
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
            (leaf.parent.parent / "pids.max").write_text(user_manager_cap + "\n")
            (leaf.parent.parent.parent / "pids.max").write_text(uid_cap + "\n")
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
            self.write_worker_counter(proc, cgroup, leaf, event_fault)
            service = leaf.parent / "docker.service"
            service.mkdir()
            (service / "pids.max").write_text("168\n")
            moved_service = service.parent.parent / "app.slice/docker.service"
            moved_service.mkdir(parents=True)
            (moved_service / "pids.max").write_text("168\n")
            runuser = root / "runuser"
            runuser.write_text(
                '#!/bin/sh\ncase "$*" in\n'
                " *docker.service*ControlGroup*)\n"
                '    if [ "$DRIFT_SERVICE" = path ] && [ -f "$SERVICE_SEEN" ]; then echo "$MOVED_SERVICE";\n'
                '    else echo "$SERVICE"; fi ;;\n'
                " *docker.service*TasksMax*)\n"
                '    if [ "$DRIFT_SERVICE" = tasks ] && [ -f "$SERVICE_SEEN" ]; then echo 96; else echo 168; fi ;;\n'
                ' *DefaultTasksMax*) echo "$MANAGER" ;;\n'
                ' *ControlGroup*) echo "$JOINED"; '
                'if [ "$CHANGE_GENERATION" = 1 ]; then sed -i "s/100$/101/" "$PROC_STAT"; fi ;;\n'
                ' *TasksMax*) echo "$TASKS" ;;\nesac\n'
            )
            runuser.chmod(0o755)
            cat = root / "cat"
            cat.write_text(
                '#!/bin/sh\n/bin/cat "$@" || exit $?\n[ "$1" != "$FAILED_CAP" ] || exit 75\n'
                'if [ "$DRIFT_UID" = 1 ] && [ "$1" = "$UID_CAP" ]; then echo 96 > "$1"; fi\n'
                'if [ "$1" = "$SERVICE_CAP" ]; then\n'
                '    : > "$SERVICE_SEEN"\n'
                '    if [ "$DRIFT_SERVICE" = cap ]; then echo 96 > "$1"; fi\n'
                "fi\n"
            )
            cat.chmod(0o755)
            environment = {
                **os.environ,
                "PATH": f"{root}:/usr/bin:/bin",
                "MANAGER": manager,
                "TASKS": tasks,
                "JOINED": path + "/wrong" if wrong_join else path,
                "CHANGE_GENERATION": str(int(changed_generation)),
                "PROC_STAT": str(proc / "stat"),
                "SERVICE": str(service).removeprefix(str(cgroup)),
                "MOVED_SERVICE": str(moved_service).removeprefix(str(cgroup)),
                "SERVICE_CAP": str(service / "pids.max"),
                "SERVICE_SEEN": str(root / "service-seen"),
                "DRIFT_SERVICE": drift_service,
                "UID_CAP": str(leaf.parent.parent.parent / "pids.max"),
                "DRIFT_UID": str(int(drift_uid)),
                "FAILED_CAP": str(
                    {
                        "root": cgroup / "pids.max",
                        "procs": leaf / "cgroup.procs",
                        "intermediate": intermediate_file,
                    }.get(failed_cap, "")
                ),
            }

            def run_shell(script: str, *args: str) -> subprocess.CompletedProcess[str]:
                script = script.replace("/proc/", str(root / "proc") + "/")
                script = script.replace("/sys/fs/cgroup", str(cgroup))
                return subprocess.run(  # noqa: S603 - fixed shell with isolated fixture paths.
                    ["/bin/sh", "-euc", script, "--", "123", PIDS_ID, "max", "512" if debian else "", *args],
                    env=environment,
                    capture_output=True,
                    text=True,
                    check=False,
                )

            binding = run_shell(pids.BIND_HELD)
            if binding.returncode:
                return binding
            return run_shell(pids.READ_HELD, binding.stdout.strip())

    def test_live_shell_rejects_old_leaf_and_unjoined_or_incomplete_state(self) -> None:
        for changes in ({"maximum": "76"}, {"manager": "76"}, {"tasks": "76"}, {"wrong_join": True}):
            with self.subTest(changes=changes):
                self.assertNotEqual(self.held_readback(**changes).returncode, 0)
        result = self.held_readback()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("manager=infinity tasks=infinity leaf=max", result.stdout)
        self.assertIn("pids.max=512", result.stdout)

    def test_debian_requires_the_held_generation_and_existing_ancestor_caps(self) -> None:
        self.assertEqual(self.held_readback(debian=True).returncode, 0)
        for changes in (
            {"maximum": "76"},
            {"wrong_join": True},
            {"changed_generation": True},
            {"root_cap": None},
            {"root_cap": "511"},
            {"uid_cap": "max"},
            {"user_manager_cap": "64"},
            {"drift_uid": True},
        ):
            with self.subTest(changes=changes):
                self.assertNotEqual(self.held_readback(debian=True, **changes).returncode, 0)

    def test_refuses_matching_stdout_from_a_failed_membership_read(self) -> None:
        for debian in (False, True):
            with self.subTest(debian=debian):
                self.assertNotEqual(self.held_readback(debian=debian, failed_cap="procs").returncode, 0)

    def test_debian_refuses_service_drift_after_first_effective_cap_read(self) -> None:
        for field in ("cap", "tasks", "path"):
            with self.subTest(field=field):
                result = self.held_readback(debian=True, drift_service=field)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("held id=", result.stdout)

    def test_worker_counter_requires_a_unique_cgroup2_mount_with_enforcing_leaf_mode(self) -> None:
        faults = (
            "mount-option",
            "super-option",
            "duplicate",
            "counter-overlay",
            "missing-mount",
            "missing",
            "legacy-fs",
            "foreign-counter",
            "ambiguous-counter",
        )
        for debian, fault in product((False, True), faults):
            with self.subTest(debian=debian, fault=fault):
                result = self.held_readback(debian=debian, event_fault=fault)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("held id=", result.stdout)

    def test_hierarchy_root_absence_and_visible_caps_are_recorded(self) -> None:
        for cap in (None, "512", "max", "0"):
            with self.subTest(root_cap=cap):
                result = self.held_readback(root_cap=cap)
                self.assertEqual(result.returncode, 0, result.stderr)
                ancestors = [row for row in result.stdout.splitlines() if row.startswith("ancestor ")]
                root_row = ancestors[-1]
                expected = "pids.max=absent hierarchy-root" if cap is None else f"pids.max={cap}"
                self.assertTrue(root_row.endswith(expected), root_row)
                self.assertIn("pids.max=512", ancestors[-2])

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

    def context(self, limit: str | None, *, image: str = UPSTREAM) -> Mock:
        expected = limit if limit in {"16", "64"} else "max"
        tasks = "infinity" if expected == "max" else expected
        ctx = Mock(spec=RuntimeContext)
        ctx.name = image
        ctx.timeout = 45
        ctx.checks = []
        ctx.assert_equal.side_effect = lambda name, actual, expected: RuntimeContext.assert_equal(
            ctx, name, actual, expected
        )
        binding = (
            f"bound id={PIDS_ID} pid=123 cgroup={PIDS_SCOPE} start=1234 "
            f"inode={PIDS_LEAF_OBJECT} root={PIDS_ROOT_OBJECT}"
        )
        held = [f"held id={PIDS_ID} pid=123 cgroup={PIDS_SCOPE} manager=infinity tasks={tasks} leaf={expected}"]
        caps = {"/user.slice/user-1000.slice": "168", "/user.slice/user-1000.slice/user@1000.service": "max"}
        for path in Path(PIDS_SCOPE).parents:
            cap = caps.get(str(path), "512") if image == DEBIAN else "512"
            held.append(f"ancestor /sys/fs/cgroup{str(path).removesuffix('/')} pids.max={cap}")
        if image == DEBIAN:
            held.append(f"guest Docker service {Path(PIDS_SCOPE).parent}/docker.service pids.max=168")
        held.append(EVENT_MODE)
        ctx.podman.side_effect = [binding, "\n".join(held)]
        return ctx

    def snapshot(
        self, configured: object, pid: object = 123, *, created: bool = False, image_id: str = PIDS_IMAGE_ID
    ) -> str:
        return json.dumps(
            [
                PIDS_ID,
                "/docker-conformance-pids-control",
                image_id,
                configured,
                0 if created else pid,
                not created,
                "0001-01-01T00:00:00Z" if created else "2026-12-21T12:00:00.123456789Z",
            ]
        )

    def test_pid_controls_require_actual_effects_and_cleanup(self) -> None:
        for image, (limit, acquired, refused, events) in product(
            (UPSTREAM, DEBIAN),
            ((None, 32, 0, 0), ("-1", 32, 0, 0), ("16", 15, 1, 1), ("64", 32, 0, 0)),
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
                with self.subTest(image=image, limit=limit, output=output):
                    ctx = self.context(limit, image=image)
                    configured = None if limit in {None, "-1"} else int(limit)
                    snapshot = self.snapshot(configured)
                    with patch.object(
                        pids,
                        "_user",
                        side_effect=[
                            PIDS_ID,
                            self.snapshot(configured, created=True),
                            PIDS_ID,
                            snapshot,
                            "ready-childless",
                            snapshot,
                            "",
                            "0",
                            output,
                            "",
                            "",
                        ],
                    ) as user:
                        if passes:
                            pids._case(ctx, "outer", "image", PIDS_IMAGE_ID, "control", limit)
                        else:
                            with self.assertRaisesRegex(ProbeError, "lacks exact acquisition"):
                                pids._case(ctx, "outer", "image", PIDS_IMAGE_ID, "control", limit)
                    self.assertEqual(user.call_args.args[2], "verify PID control cleanup (control)")
                    self.assertIn(pids.READ_HELD, ctx.podman.call_args_list[1].args)
                    self.assertEqual(ctx.exec.call_args.args[-3:], (PIDS_SCOPE, PIDS_LEAF_OBJECT, PIDS_ROOT_OBJECT))
                    self.assertEqual(user.call_args_list[-2].args[-1], PIDS_ID)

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
                    snapshot = self.snapshot(configured)
                    answers = [PIDS_ID, self.snapshot(configured, created=True)]
                    if matches:
                        answers += [PIDS_ID, snapshot, "ready-childless", snapshot, "", "0", facts]
                    answers += ["", ""]
                    ctx = self.context(limit)
                    with patch.object(pids, "_user", side_effect=answers) as user:
                        if matches:
                            pids._case(ctx, "outer", "image", PIDS_IMAGE_ID, "control", limit)
                        else:
                            with self.assertRaisesRegex(ProbeError, "configured state or worker mismatch"):
                                pids._case(ctx, "outer", "image", PIDS_IMAGE_ID, "control", limit)
                            ctx.exec.assert_not_called()
                    command = user.call_args_list[0].args[3:]
                    self.assertIn("--pull=never", command)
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
                    ctx = self.context(limit)
                    with (
                        patch.object(
                            pids,
                            "_user",
                            side_effect=[
                                PIDS_ID,
                                self.snapshot(configured, created=True),
                                PIDS_ID,
                                self.snapshot(configured, pid),
                                "",
                                "",
                            ],
                        ) as user,
                        self.assertRaisesRegex(ProbeError, "configured state or worker mismatch|stopped before"),
                    ):
                        pids._case(ctx, "outer", "image", PIDS_IMAGE_ID, "control", limit)
                    ctx.exec.assert_not_called()
                    self.assertEqual(user.call_args.args[2], "verify PID control cleanup (control)")

    def test_refuses_foreign_image_without_removing_it(self) -> None:
        ctx = self.context(None, image=DEBIAN)
        with (
            patch.object(
                pids, "_user", side_effect=[PIDS_ID, self.snapshot(None, image_id="sha256:" + "e" * 64), ""]
            ) as user,
            self.assertRaisesRegex(ProbeError, "container or image identity mismatch"),
        ):
            pids._case(ctx, "outer", "image", PIDS_IMAGE_ID, "control", None)
        self.assertFalse(any("rm" in entry.args for entry in user.call_args_list))
        ctx.exec.assert_not_called()

    def test_refuses_replaced_worker_and_keeps_first_error_if_cleanup_fails(self) -> None:
        ctx = self.context("-1", image=DEBIAN)
        answers = [
            PIDS_ID,
            self.snapshot(None, created=True),
            PIDS_ID,
            self.snapshot(None),
            "ready-childless",
            self.snapshot(None, 321),
            "",
        ]
        with (
            patch.object(pids, "_user", side_effect=[*answers, ProbeError("container still present")]) as user,
            self.assertRaisesRegex(
                ProbeError, "worker before release.*PID control cleanup failed: .*container still present"
            ),
        ):
            pids._case(ctx, "outer", "image", PIDS_IMAGE_ID, "control", "-1")
        self.assertFalse(any("kill" in entry.args for entry in user.call_args_list))
        self.assertIn("512", ctx.podman.call_args.args)
        self.assertEqual(user.call_args_list[-2].args[-1], PIDS_ID)

    def test_refuses_incomplete_effect_output_or_stale_leaf_at_cleanup(self) -> None:
        snapshot = self.snapshot(None)
        for output, leaf_error, error in (
            ("ready-childless\npids limit=max acquired=32 refused=0 reuse=1", None, "lacks exact acquisition"),
            (
                "ready-childless\npids limit=max acquired=32 refused=0 local-events=0 reuse=1",
                ProbeError("leaf still present"),
                "leaf still present",
            ),
        ):
            ctx = self.context(None, image=DEBIAN)
            ctx.exec.side_effect = [leaf_error]
            answers = [
                PIDS_ID,
                self.snapshot(None, created=True),
                PIDS_ID,
                snapshot,
                "ready-childless",
                snapshot,
                "",
                "0",
                output,
                "",
                "",
            ]
            with (
                self.subTest(output=output),
                patch.object(pids, "_user", side_effect=answers),
                self.assertRaisesRegex(ProbeError, error),
            ):
                pids._case(ctx, "outer", "image", PIDS_IMAGE_ID, "control", None)

    def test_create_custody_survives_first_inspect_and_start_failures(self) -> None:
        created = self.snapshot(None, created=True)
        for image in (UPSTREAM, DEBIAN):
            for replies, error in (
                ([ProbeError("inspect timeout")], "inspect timeout"),
                (["[truncated"], "malformed Engine inspect"),
                ([created, OSError("start disconnected")], "start disconnected"),
            ):
                ctx = self.context(None, image=image)
                with (
                    self.subTest(image=image, error=error),
                    patch.object(pids, "_user", side_effect=[PIDS_ID, *replies, "", ""]) as user,
                    self.assertRaisesRegex((ProbeError, OSError), error),
                ):
                    pids._case(ctx, "outer", "image", PIDS_IMAGE_ID, "control", None)
                self.assertEqual(user.call_args_list[-2].args[-5:], ("docker", "rm", "--force", "--volumes", PIDS_ID))
                self.assertEqual(user.call_args.args[-1], PIDS_ID)
                ctx.podman.assert_not_called()

    def test_unknown_create_hands_off_without_mutation(self) -> None:
        ctx = self.context(None, image=DEBIAN)
        with (
            patch.object(pids, "_user", side_effect=[ProbeError("create lost transport"), ""]) as user,
            self.assertRaisesRegex(ProbeError, "create lost transport.*delegated to outer teardown"),
        ):
            pids._case(ctx, "outer", "image", PIDS_IMAGE_ID, "control", None)
        self.assertEqual(user.call_count, 2)
        self.assertEqual(user.call_args.args[-1], "")

    def test_held_refusal_runs_both_absence_checks_even_when_removal_fails(self) -> None:
        for image in (UPSTREAM, DEBIAN):
            ctx = self.context("-1", image=image)
            binding = next(ctx.podman.side_effect)
            ctx.podman.side_effect = [binding, ProbeError("held policy refused")]
            ctx.exec.side_effect = ProbeError("leaf remains")
            answers = [
                PIDS_ID,
                self.snapshot(None, created=True),
                PIDS_ID,
                self.snapshot(None),
                "ready-childless",
                OSError("remove transport failed"),
                ProbeError("daemon disconnected"),
            ]
            with (
                self.subTest(image=image),
                patch.object(pids, "_user", side_effect=answers) as user,
                self.assertRaisesRegex(
                    ProbeError, "held policy refused.*remove transport failed.*daemon disconnected.*leaf remains"
                ),
            ):
                pids._case(ctx, "outer", "image", PIDS_IMAGE_ID, "control", "-1")
            self.assertEqual(user.call_args.args[-1], PIDS_ID)
            self.assertEqual(ctx.exec.call_args.args[-3:], (PIDS_SCOPE, PIDS_LEAF_OBJECT, PIDS_ROOT_OBJECT))
            self.assertEqual(ctx.checks[-2]["error"], "held policy refused")

    def test_deadline_and_receipt_bounds_refuse(self) -> None:
        with patch.object(pids.time, "monotonic", side_effect=[10, 23]), self.assertRaisesRegex(ProbeError, "deadline"):
            ctx = self.context(None)
            with patch.object(pids, "_user", side_effect=[PIDS_ID, self.snapshot(None, created=True), "", ""]) as user:
                pids._case(ctx, "outer", "image", PIDS_IMAGE_ID, "control", None)
        self.assertFalse(any("start" in entry.args for entry in user.call_args_list))
        for evidence in ("x" * (MAX_LOG + 1), "acquired=٣٢"):
            with self.subTest(evidence=evidence[:20]), self.assertRaisesRegex(ProbeError, "oversized or non-ASCII"):
                pids._receipt(evidence)

    def max_case_replies(self) -> list[str]:
        return [
            PIDS_ID,
            self.snapshot(None, created=True),
            PIDS_ID,
            self.snapshot(None),
            "ready-childless",
            self.snapshot(None),
            PIDS_ID,
            "0",
            MAX_EFFECT,
            PIDS_ID,
            "name absent\nID absent",
        ]

    def test_short_command_timeout_does_not_shorten_the_hold_window(self) -> None:
        for image in (UPSTREAM, DEBIAN):
            ctx = self.context(None, image=image)
            ctx.timeout = 1
            start = iter([100.0])
            with (
                self.subTest(image=image),
                patch.object(pids, "_user", side_effect=self.max_case_replies()) as user,
                patch.object(pids.time, "monotonic", side_effect=lambda samples=start: next(samples, 100.000001)),
            ):
                pids._case(ctx, "outer", "image", PIDS_IMAGE_ID, "control", None)
            self.assertEqual(user.call_args_list[2].args[-3:], ("docker", "start", PIDS_ID))
            self.assertTrue(all(call.kwargs["timeout"] == 1 for call in user.call_args_list[2:-2]))
            self.assertTrue(all(call.kwargs["timeout"] == 1 for call in ctx.podman.call_args_list))

    def test_final_receipt_must_arrive_strictly_before_expiry(self) -> None:
        expiry = 112.0
        for image, received in product((UPSTREAM, DEBIAN), (111.999, expiry, 112.25)):
            ctx = self.context(None, image=image)
            replies = iter(self.max_case_replies())
            clock = Mock(return_value=100.0)

            def receive(_ctx: RuntimeContext, _container: str, label: str, *_args: str, **_kwargs: int) -> str:
                if label.startswith("read PID enforcement facts"):
                    clock.return_value = received  # noqa: B023 - called synchronously within this subtest.
                return next(replies)  # noqa: B023 - called synchronously within this subtest.

            with (
                self.subTest(image=image, received=received),
                patch.object(pids, "_user", side_effect=receive) as user,
                patch.object(pids.time, "monotonic", clock),
            ):
                if received < expiry:
                    pids._case(ctx, "outer", "image", PIDS_IMAGE_ID, "control", None)
                else:
                    with self.assertRaisesRegex(ProbeError, "held worker deadline"):
                        pids._case(ctx, "outer", "image", PIDS_IMAGE_ID, "control", None)
                    self.assertIn("held worker deadline", ctx.checks[-1]["error"])
            self.assertEqual(user.call_args_list[-2].args[-5:], ("docker", "rm", "--force", "--volumes", PIDS_ID))
            self.assertEqual(user.call_args.args[-1], PIDS_ID)
            self.assertEqual(ctx.exec.call_args.args[-3:], (PIDS_SCOPE, PIDS_LEAF_OBJECT, PIDS_ROOT_OBJECT))

    def test_leaf_absence_requires_the_original_root_and_a_checked_parent_listing(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "original"
            substitute = Path(directory) / "substitute"
            substitute.mkdir()
            leaf = root / PIDS_SCOPE.lstrip("/")
            leaf.mkdir(parents=True)
            root_stat = root.stat()
            leaf_stat = leaf.stat()
            self.assertEqual(root_stat.st_dev, substitute.stat().st_dev)

            def cleanup(view: Path, *, deny_listing: bool = False) -> subprocess.CompletedProcess[str]:
                script = pids.LEAF_ABSENCE.replace("/sys/fs/cgroup", str(view))
                if deny_listing:
                    script = "ls() { return 75; }\n" + script
                return subprocess.run(  # noqa: S603 - fixed proof shell in the scratch hierarchy.
                    [
                        "/bin/sh",
                        "-euc",
                        script,
                        "--",
                        PIDS_SCOPE,
                        f"{leaf_stat.st_dev}:{leaf_stat.st_ino}",
                        f"{root_stat.st_dev}:{root_stat.st_ino}",
                    ],
                    capture_output=True,
                    check=False,
                    text=True,
                )

            self.assertNotEqual(cleanup(substitute).returncode, 0)
            self.assertNotEqual(cleanup(root).returncode, 0)
            if os.geteuid() != 0:
                leaf.parent.chmod(0)
                try:
                    self.assertNotEqual(cleanup(root).returncode, 0)
                finally:
                    leaf.parent.chmod(0o700)
            self.assertTrue(leaf.is_dir())
            leaf.rmdir()
            self.assertNotEqual(cleanup(root, deny_listing=True).returncode, 0)
            self.assertEqual(cleanup(root).returncode, 0)
            leaf.parent.rmdir()
            self.assertEqual(cleanup(root).returncode, 0)

    def test_complete_held_receipts_round_trip_at_the_transcript_limit(self) -> None:
        parent = "/user.slice/user-1000.slice/user@1000.service/" + "/".join(["x" * 75] * 6)
        caps = {"/user.slice/user-1000.slice": "168", "/user.slice/user-1000.slice/user@1000.service": "max"}

        def render(extension: str, cap: str, *, debian: bool) -> tuple[str, str]:
            leaf = f"{parent}/{extension}/docker-{PIDS_ID}.scope"
            lines = [f"held id={PIDS_ID} pid=123 cgroup={leaf} manager=infinity tasks=infinity leaf=max"]
            for ancestor in Path(leaf).parents:
                value = cap if ancestor == Path(leaf).parent else caps.get(str(ancestor), "512")
                lines.append(f"ancestor /sys/fs/cgroup{str(ancestor).removesuffix('/')} pids.max={value}")
            if debian:
                lines.append(
                    "guest Docker service /user.slice/user-1000.slice/user@1000.service/docker.service pids.max=168"
                )
            return leaf, "\n".join([*lines, EVENT_MODE])

        for debian, size in product((False, True), (4000, 4001, 4096)):
            with self.subTest(debian=debian, size=size):
                _, seed = render("x", "0", debian=debian)
                extra, odd = divmod(size - len(seed), 2)
                leaf, complete = render("x" * (1 + extra), "10" if odd else "0", debian=debian)
                self.assertEqual(len(complete), size)
                ctx = object.__new__(RuntimeContext)
                ctx.timeout = 45
                ctx.checks = []
                completed = subprocess.CompletedProcess(["stub"], 0, f"{complete}\n", "")
                with patch.object(subprocess, "run", return_value=completed):
                    observed = ctx.command("read held proof", ["stub"])
                if size == MAX_LOG:
                    self.assertEqual(ctx.checks[-1]["stdout"], complete)
                    pids._check_held_receipt(observed, PIDS_ID, 123, leaf, "max", debian=debian)
                    pids._check_held_receipt(ctx.checks[-1]["stdout"], PIDS_ID, 123, leaf, "max", debian=debian)
                else:
                    with self.assertRaisesRegex(ProbeError, "oversized"):
                        pids._check_held_receipt(observed, PIDS_ID, 123, leaf, "max", debian=debian)

    def test_existing_sampler_binding_is_invocation_scoped_and_cleanup_survives_refusal(self) -> None:
        self.checkpoint.side_effect = checkpoint_conformance_store
        for image in (UPSTREAM, DEBIAN):
            ctx = self.context(None, image=image)
            other = self.context(None, image=image)
            budget = IsolatedStoreDiskBudget(ctx)

            def create_and_refuse(*args: str, monitor: IsolatedStoreDiskBudget = budget, **_kwargs: int) -> str:
                if "create" in args:
                    monitor.peak_bytes = monitor.limit_bytes + 1
                    return PIDS_ID
                return ""

            with (
                self.subTest(image=image),
                patch.object(budget, "_measure"),
                patch.object(pids, "_user", side_effect=create_and_refuse) as user,
                self.assertRaisesRegex(ProbeError, "exceeded"),
                budget,
            ):
                with self.assertRaisesRegex(ProbeError, "no disk budget"):
                    checkpoint_conformance_store(other)
                pids._case(ctx, "outer", "image", PIDS_IMAGE_ID, "control", None)
            self.assertEqual(user.call_args_list[-2].args[-1], PIDS_ID)
            self.assertFalse(any("inspect" in entry.args for entry in user.call_args_list))
            with self.assertRaisesRegex(ProbeError, "no disk budget"):
                checkpoint_conformance_store(ctx)

    def test_sampler_error_before_release_preserves_held_leaf_cleanup(self) -> None:
        self.checkpoint.side_effect = checkpoint_conformance_store
        ctx = self.context(None, image=DEBIAN)
        budget = IsolatedStoreDiskBudget(ctx)
        replies = iter([PIDS_ID, self.snapshot(None, created=True), PIDS_ID, self.snapshot(None), "ready-childless"])

        def refuse_after_recheck(_ctx: RuntimeContext, _container: str, label: str, *_args: str, **_kwargs: int) -> str:
            if label.startswith("recheck held Engine"):
                budget._error = "disk sample failed"
                return self.snapshot(None)
            return next(replies, "")

        with (
            patch.object(budget, "_measure"),
            patch.object(pids, "_user", side_effect=refuse_after_recheck) as user,
            self.assertRaisesRegex(ProbeError, "disk sample failed"),
            budget,
        ):
            pids._case(ctx, "outer", "image", PIDS_IMAGE_ID, "control", None)
        self.assertFalse(any("kill" in entry.args for entry in user.call_args_list))
        self.assertEqual(ctx.exec.call_args.args[-3:], (PIDS_SCOPE, PIDS_LEAF_OBJECT, PIDS_ROOT_OBJECT))

    def test_budget_binding_resets_even_when_final_sample_raises(self) -> None:
        ctx = self.context(None, image=DEBIAN)
        budget = IsolatedStoreDiskBudget(ctx)
        with (
            patch.object(budget, "_measure", side_effect=[None, ProbeError("final sample refused")]),
            self.assertRaisesRegex(ProbeError, "final sample refused"),
            budget,
        ):
            checkpoint_conformance_store(ctx)
        with self.assertRaisesRegex(ProbeError, "no disk budget"):
            checkpoint_conformance_store(ctx)

    def test_refusal_before_create_has_no_allocation_to_clean(self) -> None:
        self.checkpoint.side_effect = ProbeError("store refused before CREATE")
        ctx = self.context(None, image=DEBIAN)
        with patch.object(pids, "_user") as user, self.assertRaisesRegex(ProbeError, "store refused before CREATE"):
            pids._case(ctx, "outer", "image", PIDS_IMAGE_ID, "control", None)
        user.assert_not_called()
        ctx.podman.assert_not_called()

    def test_cleanup_census_queries_id_when_name_query_fails(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            calls = root / "calls"
            docker = root / "docker"
            docker.write_text(
                '#!/bin/sh\nprintf "%s\\n" "$*" >> "$CALLS"\n'
                'case "$*" in *name=*) exit 75 ;; *id=*) exit 0 ;; esac\nexit 1\n'
            )
            docker.chmod(0o755)
            result = subprocess.run(  # noqa: S603 - fixed shell and inert Docker command shim.
                ["/bin/sh", "-euc", pids.CENSUS, "--", "docker-conformance-pids-control", PIDS_ID],
                env={**os.environ, "PATH": f"{root}:/usr/bin:/bin", "CALLS": str(calls)},
                check=False,
                capture_output=True,
                text=True,
            )
        self.assertEqual(result.returncode, 1)
        self.assertIn("ID absent", result.stdout)
        self.assertIn("name absence unverified", result.stderr)

    def test_all_live_controls_are_called(self) -> None:
        for image in (UPSTREAM, DEBIAN):
            ctx = self.context(None, image=image)
            with (
                self.subTest(image=image),
                patch.object(pids, "_case") as case,
                patch.object(pids, "_user", return_value=PIDS_IMAGE_ID),
            ):
                pids.verify_pids(ctx, "outer", "image")
                self.assertEqual(
                    [entry.args[-3:] for entry in case.call_args_list],
                    [
                        (PIDS_IMAGE_ID, "default", None),
                        (PIDS_IMAGE_ID, "finite16", "16"),
                        (PIDS_IMAGE_ID, "finite64", "64"),
                        (PIDS_IMAGE_ID, "unlimited", "-1"),
                    ],
                )
                if image == DEBIAN:
                    self.assertEqual(ctx.exec.call_args.args[-1], pids.DEBIAN_POLICY)
                else:
                    ctx.exec.assert_not_called()


if __name__ == "__main__":
    unittest.main()
