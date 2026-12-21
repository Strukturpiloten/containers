"""Fail-closed producer fixture enforcement checks."""

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, call, patch

from scripts.runtime_docker import _run_nested_docker
from scripts.runtime_docker_conformance import _verify_memory, verify_enforcement, verify_systemd
from scripts.runtime_tests import ProbeError, RuntimeContext

CONTAINER_ID = "c" * 64
MATCHING_EVENT = json.dumps({"Action": "oom", "Actor": {"ID": CONTAINER_ID}})
COUNTERS = "before 67108864 0 0\nafter 67108864 1 1\nchild-sigkill"
FINITE = ("--memory", "64m", "--memory-swap", "64m")


class DockerMountTests(unittest.TestCase):
    def test_guest_bind_source_matches_mount_and_failure_cleanup(self) -> None:
        temporary_source = "/tmp/docker-native-bind"  # noqa: S108 - path inside the disposable guest.
        executed = {
            "read Docker API versions": '{"Version":"20.10.5","ApiVersion":"1.41","MinAPIVersion":"1.12"}',
            "inspect Docker storage and security": '{"Driver":"vfs","SecurityOptions":["name=rootless"]}',
        }
        error = "mount test failed"

        def guest_exec(check: str, _outer: str, *_args: str) -> str:
            if check == "read bind and named volume mounts":
                raise ProbeError(error)
            return executed.get(check, "")

        for name, systemd, source in (
            ("docker-debian-11-conformance-rootless", True, "/dockerlens-native/docker-native-bind"),
            ("docker-29-8-1-conformance-rootless", True, temporary_source),
            ("docker-debian-11-rootless", False, temporary_source),
        ):
            with self.subTest(name=name):
                ctx = Mock(spec=RuntimeContext)
                ctx.name = name
                ctx.directory = Path("isolated-store")
                ctx.image_ref = "fixture"
                ctx.start.return_value = "outer"
                profile = {"mode": "rootless", "launcher": "systemd" if systemd else "direct"}
                ctx.exec.side_effect = guest_exec
                with (
                    patch("scripts.runtime_docker.verify_outer_container_limits"),
                    patch("scripts.runtime_docker.verify_systemd"),
                    patch("scripts.runtime_docker.verify_enforcement"),
                    patch(
                        "scripts.runtime_docker.conformance_user_exec",
                        side_effect=lambda _, c, n, *a: guest_exec(n, c, *a),
                    ) as user,
                    self.assertRaisesRegex(ProbeError, error),
                ):
                    _run_nested_docker(ctx, profile | {"outerPrivilege": "privileged"}, "1000", Mock())
                commands = (
                    {entry.args[2]: entry.args[3:] for entry in user.call_args_list}
                    if systemd
                    else {entry.args[0]: entry.args[2:] for entry in ctx.exec.call_args_list}
                )
                self.assertEqual(commands["create synthetic bind source"][-2:], ("--", source))
                read = commands["read bind and named volume mounts"]
                self.assertIn(f"type=bind,source={source},target=/bind,readonly", read)
                self.assertIn("type=volume,source=docker-native-probe,target=/volume", read)
                self.assertIn("cat /volume/marker; cat /bind/marker", read[-1])
                self.assertEqual("Read-only file system" in read[-1], source.startswith("/dockerlens-native/"))
                cleanup, readback = ctx.exec.call_args_list[-2:]
                self.assertEqual(cleanup.args[-2:], ("--", source))
                if source.startswith("/dockerlens-native/"):
                    self.assertEqual(readback.args[-2:], ("--", source))
                    self.assert_cleanup_readback(readback.args[4])
                else:
                    self.assertIn("! docker volume inspect docker-native-probe", readback.args[-1])
                self.assertEqual(ctx.podman.call_args.args[0], "wait for owned Docker daemon exit")

    def assert_cleanup_readback(self, script: str) -> None:
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "missing-bind"
            for daemon, expected in (("return 0", True), ("return 1", False), ("echo resource-id", False)):
                # Exercise the actual shell readback with empty, unavailable,
                # and nonempty daemon inventories.
                result = subprocess.run(  # noqa: S603 - fixed shell command and local arguments.
                    ["/bin/sh", "-ec", f"docker() {{ {daemon}; }}; {script}", "--", str(source)],
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(result.returncode == 0, expected)


class ConformanceEnforcementTests(unittest.TestCase):
    def test_limit_with_local_oom_and_matching_engine_event(self) -> None:
        ctx = Mock(spec=RuntimeContext)
        with patch(
            "scripts.runtime_docker_conformance._user",
            side_effect=[CONTAINER_ID, "137", '{"OOMKilled": true, "ExitCode": 137}', COUNTERS, MATCHING_EVENT, "", ""],
        ):
            _verify_memory(ctx, "outer", "fixture", "finite", FINITE)

    def test_incomplete_oom_evidence_refuses_and_cleans_up(self) -> None:
        valid_state = '{"OOMKilled": true, "ExitCode": 137}'
        for wait, state, counters, events, reason in (
            ("0", valid_state, COUNTERS, MATCHING_EVENT, "state or limit mismatch"),
            ("137", valid_state.replace("137", "0"), COUNTERS, MATCHING_EVENT, "state or limit mismatch"),
            ("137", valid_state.replace("true", "false"), COUNTERS, MATCHING_EVENT, "state or limit mismatch"),
            (
                "137",
                valid_state,
                COUNTERS.replace("after 67108864 1 1", "after 67108864 0 0"),
                MATCHING_EVENT,
                "lacks local OOM",
            ),
            ("137", valid_state, COUNTERS.replace("child-sigkill", ""), MATCHING_EVENT, "lacks local OOM"),
            (
                "137",
                valid_state,
                COUNTERS,
                MATCHING_EVENT.replace(CONTAINER_ID, "a" * 64),
                "lacks a matching Docker OOM event",
            ),
            ("137", valid_state, COUNTERS, "", "lacks a matching Docker OOM event"),
        ):
            with (
                self.subTest(reason=reason, wait=wait, state=state, counters=counters, events=events),
                patch(
                    "scripts.runtime_docker_conformance._user",
                    side_effect=[
                        CONTAINER_ID,
                        wait,
                        state,
                        counters,
                        events,
                        "",
                        "",
                    ],
                ) as run,
                self.assertRaisesRegex(ProbeError, reason),
            ):
                _verify_memory(Mock(spec=RuntimeContext), "outer", "fixture", "finite", FINITE)
            self.assertEqual(
                run.call_args_list[-2].args[3:],
                ("docker", "rm", "--force", "--volumes", "docker-conformance-memory-finite"),
            )
            self.assertEqual(run.call_args.args[2], "verify memory probe cleanup")

    def test_uncapped_requires_completed_write_and_no_oom(self) -> None:
        for case, limits in (("omitted", ()), ("zero", ("--memory", "0"))):
            for write, events in (("", ""), ("\nwritten 100663296", MATCHING_EVENT)):
                with (
                    self.subTest(case=case, write=write, events=events),
                    patch(
                        "scripts.runtime_docker_conformance._user",
                        side_effect=[
                            CONTAINER_ID,
                            "0",
                            '{"OOMKilled": false, "ExitCode": 0}',
                            "before max 0 0\nafter max 0 0" + write,
                            events,
                            "",
                            "",
                        ],
                    ) as guest,
                    self.assertRaisesRegex(ProbeError, "did not complete without OOM"),
                ):
                    _verify_memory(Mock(spec=RuntimeContext), "outer", "fixture", case, limits)
                self.assertEqual(guest.call_args.args[2], "verify memory probe cleanup")

    def test_single_pid1_requires_its_own_exit_flag_and_engine_event(self) -> None:
        with patch(
            "scripts.runtime_docker_conformance._user",
            side_effect=[
                CONTAINER_ID,
                "137",
                '{"OOMKilled": true, "ExitCode": 137}',
                "before 33554432 0 0",
                MATCHING_EVENT,
                "",
                "",
            ],
        ) as guest:
            _verify_memory(Mock(spec=RuntimeContext), "outer", "fixture", "single-pid1", ("--memory", "32m"))
        self.assertEqual(guest.call_args_list[0].args[-1], "memory-single-pid1")

    def test_only_the_two_named_fixtures_record_the_deferral(self) -> None:
        for name, deferred in (
            ("docker-29-8-1-conformance-rootless", True),
            ("docker-debian-11-conformance-rootless", True),
            ("docker-29-8-1-conformance-rootless-other", False),
            ("docker-debian-11-rootless", False),
        ):
            ctx = object.__new__(RuntimeContext)
            ctx.name = name
            ctx.checks = []
            with (
                self.subTest(image=name),
                patch("scripts.runtime_docker_conformance._verify_memory") as memory,
                patch("scripts.runtime_docker_conformance._user", return_value="bounded-pid-refusal") as guest,
                patch("scripts.runtime_docker_conformance.checkpoint_conformance_store"),
                patch("scripts.runtime_docker_pids.verify_pids") as pids,
            ):
                verify_enforcement(ctx, "outer", "fixture")
                if deferred:
                    pids.assert_called_once_with(ctx, "outer", "fixture")
                else:
                    pids.assert_not_called()
                expected = [
                    call(ctx, "outer", "fixture", "omitted", ()),
                    call(ctx, "outer", "fixture", "zero", ("--memory", "0")),
                    call(ctx, "outer", "fixture", "finite", FINITE),
                ]
                if deferred:
                    self.assertEqual(
                        ctx.checks,
                        [
                            {
                                "name": "32 MiB single-PID1 OOM reporting",
                                "status": "skipped",
                                "reason": "Deferred for DockerLens 0.2.0 (https://github.com/Strukturpiloten/docker-lens/issues/312)",
                            }
                        ],
                    )
                else:
                    expected.append(
                        call(ctx, "outer", "fixture", "single-pid1", ("--memory", "32m", "--memory-swap", "32m"))
                    )
                    self.assertEqual(ctx.checks, [])
                self.assertEqual(memory.call_args_list, expected)
                self.assertEqual(guest.call_args.args[-1], "pids")

    def test_docker_controller_readback_is_still_required(self) -> None:
        ctx = Mock(spec=RuntimeContext)
        ctx.checks = []
        ctx.exec.side_effect = ["systemd", "", ""]
        ctx.assert_equal.side_effect = lambda check, actual, expected: RuntimeContext.assert_equal(
            ctx, check, actual, expected
        )
        with (
            patch("scripts.runtime_docker_conformance._user", side_effect=["", "systemd 2 false true"]),
            self.assertRaisesRegex(ProbeError, "Docker systemd, cgroup v2, memory and PIDs"),
        ):
            verify_systemd(ctx, "outer")
        self.assertEqual(ctx.checks[-1]["status"], "failed")

    def test_pid_success_exit_without_positive_event_refuses(self) -> None:
        ctx = Mock(spec=RuntimeContext)
        ctx.name = "docker-debian-11-conformance-rootless"
        with (
            patch("scripts.runtime_docker_conformance._verify_memory") as memory,
            patch("scripts.runtime_docker_conformance._user", return_value=""),
            patch("scripts.runtime_docker_conformance.checkpoint_conformance_store"),
            patch("scripts.runtime_docker_pids.verify_pids"),
            self.assertRaisesRegex(ProbeError, "PID probe lacks"),
        ):
            verify_enforcement(ctx, "outer", "fixture")
        self.assertEqual([call.args[-2] for call in memory.call_args_list], ["omitted", "zero", "finite"])
        ctx.skip.assert_not_called()
