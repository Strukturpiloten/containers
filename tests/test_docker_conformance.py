"""Fail-closed producer fixture enforcement checks."""

import json
import unittest
from unittest.mock import Mock, patch

from scripts.runtime_docker_conformance import _verify_memory, verify_enforcement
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
        for state, counters, events, reason in (
            (False, COUNTERS, MATCHING_EVENT, "state or limit mismatch"),
            (True, COUNTERS.replace("after 67108864 1 1", "after 67108864 0 0"), MATCHING_EVENT, "lacks local OOM"),
            (True, COUNTERS, MATCHING_EVENT.replace(CONTAINER_ID, "a" * 64), "lacks a matching Docker OOM event"),
            (True, COUNTERS, "", "lacks a matching Docker OOM event"),
        ):
            with (
                self.subTest(reason=reason, state=state, counters=counters, events=events),
                patch(
                    "scripts.runtime_docker_conformance._user",
                    side_effect=[
                        CONTAINER_ID,
                        "137",
                        json.dumps({"OOMKilled": state, "ExitCode": 137}),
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

    def test_uncapped_requires_completed_write_and_no_oom(self) -> None:
        with patch(
            "scripts.runtime_docker_conformance._user",
            side_effect=[
                CONTAINER_ID,
                "0",
                '{"OOMKilled": false, "ExitCode": 0}',
                "before max 0 0\nafter max 0 0\nwritten 100663296",
                "",
                "",
                "",
            ],
        ):
            _verify_memory(Mock(spec=RuntimeContext), "outer", "fixture", "zero", ("--memory", "0"))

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

    def test_pid_success_exit_without_positive_event_refuses(self) -> None:
        with (
            patch("scripts.runtime_docker_conformance._verify_memory") as memory,
            patch("scripts.runtime_docker_conformance._user", return_value=""),
            self.assertRaisesRegex(ProbeError, "PID probe lacks"),
        ):
            verify_enforcement(Mock(spec=RuntimeContext), "outer", "fixture")
        self.assertEqual([call.args[-2] for call in memory.call_args_list], ["omitted", "zero", "finite"])
