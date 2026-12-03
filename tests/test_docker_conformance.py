"""Fail-closed producer fixture enforcement checks."""

import json
import unittest
from unittest.mock import Mock, call, patch

from scripts.runtime_docker_conformance import _verify_memory, verify_enforcement, verify_systemd
from scripts.runtime_tests import ProbeError, RuntimeContext

CONTAINER_ID = "c" * 64
MATCHING_EVENT = json.dumps({"Action": "oom", "Actor": {"ID": CONTAINER_ID}})
COUNTERS = "before 67108864 0 0\nafter 67108864 1 1\nchild-sigkill"
FINITE = ("--memory", "64m", "--memory-swap", "64m")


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
            ):
                verify_enforcement(ctx, "outer", "fixture")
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
            self.assertRaisesRegex(ProbeError, "PID probe lacks"),
        ):
            verify_enforcement(ctx, "outer", "fixture")
        self.assertEqual([call.args[-2] for call in memory.call_args_list], ["omitted", "zero", "finite"])
        ctx.skip.assert_not_called()
