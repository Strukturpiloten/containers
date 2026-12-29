"""Resource limits for nested Docker probes without starting service containers."""

from __future__ import annotations

import signal
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, call, patch

from scripts.runtime_docker import _run_nested_docker, run_docker
from scripts.runtime_resource_budgets import (
    CPU_LIMIT,
    MEMORY_LIMIT_BYTES,
    PIDS_LIMIT,
    STORE_SAMPLE_ATTEMPTS,
    IsolatedStoreDiskBudget,
    outer_container_limits,
    verify_outer_container_limits,
)
from scripts.runtime_tests import ProbeError


class DockerResourceBudgetTests(unittest.TestCase):
    def test_outer_runs_have_limits_before_daemon_start(self) -> None:
        ctx = MagicMock()
        ctx.image_ref = "localhost/docker:test"
        ctx.directory = Path("isolated-docker-budget-test")
        ctx.podman.return_value = "Docker version 29.8.1"
        ctx.start.side_effect = ProbeError("stop before starting services")
        profile = {"mode": "rootful", "outerPrivilege": "privileged"}
        with (
            patch("scripts.runtime_docker.IsolatedStoreDiskBudget"),
            self.assertRaisesRegex(ProbeError, "stop before starting services"),
        ):
            run_docker(ctx, profile, archive=Path("unused.tar"), allow_privileged=True, skip_nested=False)
        cli_args = ctx.podman.call_args_list[0].args
        outer_args = ctx.start.call_args.kwargs["options"]
        for flag, value in zip(outer_container_limits()[::2], outer_container_limits()[1::2], strict=True):
            self.assertEqual(cli_args[cli_args.index(flag) + 1], value)
            self.assertEqual(outer_args[outer_args.index(flag) + 1], value)
        self.assertIn("--privileged", outer_args)
        self.assertEqual(outer_args[outer_args.index("--cgroupns") + 1], "private")
        self.assertIn("--volume", outer_args)  # The offline fixture mount remains intact.

    def test_disk_checkpoint_after_outer_start_still_cleans_up_owned_container(self) -> None:
        ctx = MagicMock()
        ctx.directory = Path("task-owned-store")
        ctx.image_ref = "localhost/docker:test"
        ctx.start.return_value = "outer-id"
        budget = MagicMock()
        budget.checkpoint.side_effect = [None, None, None, ProbeError("disk budget exceeded")]
        profile = {"mode": "rootful", "outerPrivilege": "privileged"}
        with self.assertRaisesRegex(ProbeError, "disk budget exceeded"):
            _run_nested_docker(ctx, profile, "0", budget)
        ctx.logs.assert_called_once_with("outer-id")
        ctx.podman.assert_any_call(
            "signal owned Docker daemon PID 1", "exec", "outer-id", "sh", "-c", "kill -TERM 1", check=False
        )
        ctx.podman.assert_any_call("wait for owned Docker daemon exit", "wait", "outer-id", timeout=30)

    def test_effective_cgroup_limits_are_recorded_and_unbounded_values_fail(self) -> None:
        ctx = MagicMock()
        ctx.checks = []
        ctx.exec.return_value = f"{CPU_LIMIT * 100000} 100000\n{MEMORY_LIMIT_BYTES}\n{PIDS_LIMIT}"
        verify_outer_container_limits(ctx, "outer-id")
        check = ctx.checks[-1]
        self.assertEqual(check["status"], "passed")
        self.assertEqual(check["requested"]["memoryBytes"], MEMORY_LIMIT_BYTES)
        self.assertEqual(check["readback"]["pids"], PIDS_LIMIT)

        ctx.exec.return_value = "max 100000\nmax\nmax"
        with self.assertRaisesRegex(ProbeError, "not enforced"):
            verify_outer_container_limits(ctx, "outer-id")
        self.assertEqual(ctx.checks[-1]["status"], "failed")

    def test_disk_admission_and_growth_use_only_the_task_store(self) -> None:
        with tempfile.TemporaryDirectory(prefix="strukturpiloten-budget-test-") as directory:
            root = Path(directory)
            ctx = SimpleNamespace(directory=root, _sudo=[], checks=[])
            limit = 1024**2
            with (
                self.assertRaisesRegex(ProbeError, "exceeded"),
                IsolatedStoreDiskBudget(ctx, limit_bytes=limit, poll_seconds=0.01),
            ):
                (root / "growth").write_bytes(b"x" * (2 * limit))
            check = ctx.checks[-1]
            self.assertEqual(check["status"], "failed")
            self.assertEqual(check["limitBytes"], limit)
            self.assertGreater(check["overshootBytes"], 0)
            self.assertGreaterEqual(check["samples"], 2)

            ctx.checks.clear()
            with self.assertRaisesRegex(ProbeError, "exceeded"), IsolatedStoreDiskBudget(ctx, limit_bytes=limit):
                self.fail("oversized store should fail admission before nested work")
            self.assertEqual(ctx.checks[-1]["status"], "failed")

            (root / "growth").unlink()
            ctx.checks.clear()
            with IsolatedStoreDiskBudget(ctx, limit_bytes=limit):
                pass
            self.assertEqual(ctx.checks[-1]["status"], "passed")
            self.assertEqual(ctx.checks[-1]["overshootBytes"], 0)

    def test_disk_sampler_retries_transient_disappearance_but_not_permission_errors(self) -> None:
        ctx = SimpleNamespace(directory=Path("task-owned-store"), _sudo=[], checks=[])
        budget = IsolatedStoreDiskBudget(ctx)
        budget._du_once = MagicMock(
            side_effect=[
                (1, "", "du: cannot access 'gone': No such file or directory"),
                (0, "4096\ttask-owned-store", ""),
            ]
        )
        budget._measure()
        self.assertEqual(budget.samples, 1)
        self.assertEqual(budget.transient_retries, 1)
        self.assertEqual(budget._du_once.call_count, 2)

        budget._du_once = MagicMock(return_value=(1, "", "du: cannot read 'secret': Permission denied"))
        with self.assertRaisesRegex(ProbeError, "Permission denied"):
            budget._measure()
        budget._du_once.assert_called_once_with()

    def test_disk_sampler_timeout_kills_its_process_group(self) -> None:
        ctx = SimpleNamespace(
            name="docker-debian-11-conformance-rootless", directory=Path("task-owned-store"), _sudo=[]
        )
        budget = IsolatedStoreDiskBudget(ctx)
        process = MagicMock()
        process.pid = 12345
        process.communicate.side_effect = [subprocess.TimeoutExpired("du", 5), ("", "")]
        process.poll.return_value = None
        with (
            patch("scripts.runtime_resource_budgets.subprocess.Popen", return_value=process) as popen,
            patch("scripts.runtime_resource_budgets.os.killpg") as kill_group,
            patch("scripts.runtime_resource_budgets.time.sleep") as sleep,
            self.assertRaisesRegex(ProbeError, "timed out"),
        ):
            budget._measure()
        kill_group.assert_called_once_with(process.pid, signal.SIGKILL)
        popen.assert_called_once()
        self.assertEqual(popen.call_args.args[0][:4], ["timeout", "--signal=KILL", "5s", "du"])
        self.assertFalse(popen.call_args.kwargs["text"])
        self.assertEqual(popen.call_args.kwargs["env"]["LC_ALL"], "C")
        self.assertEqual(process.communicate.call_args_list, [call(timeout=8), call(timeout=3)])
        sleep.assert_not_called()

    def test_debian_disk_sampler_preserves_raw_framing_and_rejects_invalid_encoding(self) -> None:
        ctx = SimpleNamespace(
            name="docker-debian-11-conformance-rootless", directory=Path("task-owned-store"), _sudo=[]
        )
        budget = IsolatedStoreDiskBudget(ctx)
        process = MagicMock(returncode=1)
        process.poll.return_value = 1
        with patch("scripts.runtime_resource_budgets.subprocess.Popen", return_value=process):
            process.communicate.return_value = (b"", b"diagnostic\r\n")
            self.assertEqual(budget._du_once(), (1, "", "diagnostic\r\n"))
            for output in ((b"\xff\troot\n", b""), (b"", b"diagnostic \xff\n")):
                with self.subTest(output=output):
                    process.communicate.return_value = output
                    with self.assertRaisesRegex(ProbeError, "invalid encoding"):
                        budget._du_once()

    def test_docker_29_8_1_sampler_keeps_its_journal_retry_behavior(self) -> None:
        ctx = SimpleNamespace(name="docker-29-8-1-conformance-rootless", directory=Path("task-owned-store"), checks=[])
        budget = IsolatedStoreDiskBudget(ctx)
        vanished = (1, "1024\ttask-owned-store", "du: cannot access 'db.sql-journal': No such file or directory")
        budget._du_once = MagicMock(side_effect=[vanished, vanished, vanished, (0, "4096\ttask-owned-store", "")])
        with patch("scripts.runtime_resource_budgets.time.sleep") as sleep:
            budget._measure()
        self.assertEqual(budget.samples, 1)
        self.assertEqual(budget.peak_bytes, 4096)  # Only the successful scan counts.
        self.assertEqual(budget.transient_retries, 3)
        self.assertEqual(sleep.call_args_list, [call(0.05), call(0.1), call(0.2)])
        self.assertEqual(budget._du_once.call_count, 4)
        budget._record()
        self.assertEqual(ctx.checks[-1]["sampleInitialRetryDelaySeconds"], 0.05)

    def test_disk_sampler_exhaustion_and_nontransient_errors_fail_closed(self) -> None:
        for status, diagnostic, attempts in (
            (1, "du: cannot access 'db.sql-journal': No such file or directory", STORE_SAMPLE_ATTEMPTS),
            (1, "du: cannot read 'secret': Permission denied", 1),
            (1, "du: No such file or directory\ndu: Permission denied", 1),
            (124, "du: cannot access 'db.sql-journal': No such file or directory", 1),
            (137, "du: cannot access 'db.sql-journal': No such file or directory", 1),
        ):
            with self.subTest(status=status, diagnostic=diagnostic):
                ctx = SimpleNamespace(directory=Path("task-owned-store"), _sudo=[], checks=[])
                budget = IsolatedStoreDiskBudget(ctx)
                budget._du_once = MagicMock(return_value=(status, "1024\ttask-owned-store", diagnostic))
                with patch("scripts.runtime_resource_budgets.time.sleep"), self.assertRaises(ProbeError):
                    budget._measure()
                self.assertEqual(budget._du_once.call_count, attempts)
                self.assertEqual(budget.samples, 0)
                self.assertEqual(budget.peak_bytes, 0)


class Debian11VfsDiskSamplerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())) / "task-owned-store"
        self.root.mkdir()
        self.ctx = SimpleNamespace(name="docker-debian-11-conformance-rootless", directory=self.root, checks=[])
        self.budget = IsolatedStoreDiskBudget(self.ctx, limit_bytes=4096)
        self.du = self.enterContext(patch.object(self.budget, "_du_once"))
        self.sleep = self.enterContext(patch("scripts.runtime_resource_budgets.time.sleep"))
        self.clean = f"4096\t{self.root}\n"
        layer = self.root / "root/volumes/id/_data/vfs/dir/layer-init"
        self.vanished = f"du: cannot access '{layer}': No such file or directory\n"

    def test_clean_full_scan_at_budget_is_accepted_immediately(self) -> None:
        self.du.return_value = (0, self.clean, "")
        self.budget._measure()
        self.budget.checkpoint()
        self.du.assert_called_once_with()
        self.sleep.assert_not_called()
        self.assertEqual(self.budget.samples, 1)
        self.assertEqual(self.budget.peak_bytes, 4096)

    def test_owned_descendants_can_disappear_before_one_full_scan_succeeds(self) -> None:
        layer = self.root / "root/volumes/id/_data/vfs/dir/layer"
        second = f"du: cannot read directory '{layer}': No such file or directory\n"
        partial = (1, f"1024\t{self.root}\n", self.vanished + second)
        self.du.side_effect = [partial, partial, partial, (0, self.clean, "")]
        self.budget._measure()
        self.budget.checkpoint()
        self.assertEqual(self.du.call_count, 4)
        self.assertEqual(self.sleep.call_args_list, [call(0.1), call(0.25), call(0.5)])
        self.assertEqual(self.budget.transient_retries, 3)
        self.assertEqual(self.budget.samples, 1)
        self.assertEqual(self.budget.peak_bytes, 4096)

    def test_resampling_exhaustion_discards_every_partial_count(self) -> None:
        self.du.return_value = (1, self.clean, self.vanished)
        with self.assertRaisesRegex(ProbeError, "measurement failed"):
            self.budget._measure()
        self.assertEqual(self.du.call_count, 4)
        self.assertEqual(self.sleep.call_args_list, [call(0.1), call(0.25), call(0.5)])
        self.assertEqual(self.budget.transient_retries, 3)
        self.assertEqual(self.budget.samples, 0)
        self.assertEqual(self.budget.peak_bytes, 0)

    def test_gnu_du_quoted_owned_paths_are_retryable(self) -> None:
        quotes = (
            f'"{self.root}/layer\'init"',
            rf"'{self.root}/layer'$'\377'",
            rf"'{self.root}/layer'\'''$'\377'",
            rf"'{self.root}/line'$'\n''break'",
            rf"'{self.root}/literal\057name'",
        )
        diagnostics = "".join(f"du: cannot access {quoted}: No such file or directory\n" for quoted in quotes)
        self.du.side_effect = [(1, "", diagnostics), (0, self.clean, "")]
        self.budget._measure()
        self.assertEqual(self.du.call_count, 2)
        self.sleep.assert_called_once_with(0.1)
        self.assertEqual(self.budget.samples, 1)

    def test_only_owned_descendant_disappearance_is_retryable(self) -> None:
        for status, diagnostic in (
            (1, f"du: cannot access '{self.root}': No such file or directory\n"),
            (1, f"du: cannot access '{self.root}-other/gone': No such file or directory\n"),
            (1, f"du: cannot access '{self.root}/../other/gone': No such file or directory\n"),
            (1, f"du: cannot access '{self.root}/blocked': Permission denied\n"),
            (1, self.vanished + f"du: cannot access '{self.root}/blocked': Permission denied\n"),
            (1, self.vanished + f"du: cannot access '{self.root}-other/gone': No such file or directory\n"),
            (1, "No such file or directory\n"),
            (1, ""),
            (124, self.vanished),
            (137, self.vanished),
            (0, self.vanished),
        ):
            with self.subTest(status=status, diagnostic=diagnostic):
                self.du.reset_mock()
                self.du.return_value = (status, self.clean, diagnostic)
                with self.assertRaises(ProbeError):
                    self.budget._measure()
                self.du.assert_called_once_with()
                self.sleep.assert_not_called()
                self.assertEqual(self.budget.samples, 0)

    def test_incomplete_or_ambiguous_diagnostics_are_not_retryable(self) -> None:
        for diagnostic in (
            self.vanished.rstrip("\n"),
            self.vanished + self.vanished.rstrip("\n"),
            self.vanished.replace("\n", "\r\n"),
            self.vanished + "\n",
            f"du: cannot access '{self.root}/bad\npath': No such file or directory\n",
            f'du: cannot access "{self.root}/$name": No such file or directory\n',
            f"du: cannot access '{self.root}/x'$(): No such file or directory\n",
            rf"du: cannot access '{self.root}/x'$'\xFF': No such file or directory" + "\n",
            rf"du: cannot access '{self.root}/x'$'\000': No such file or directory" + "\n",
            rf"du: cannot access '{self.root}/'$'\056\056\057''outside': No such file or directory" + "\n",
            rf"du: cannot access '{self.root}/../outside'$'\377': No such file or directory" + "\n",
            self.vanished + rf"du: cannot access '{self.root}-other/gone'$'\377': No such file or directory" + "\n",
        ):
            with self.subTest(diagnostic=diagnostic):
                self.du.reset_mock()
                self.du.return_value = (1, self.clean, diagnostic)
                with self.assertRaisesRegex(ProbeError, "measurement failed"):
                    self.budget._measure()
                self.du.assert_called_once_with()
                self.sleep.assert_not_called()
                self.assertEqual(self.budget.samples, 0)

    def test_missing_store_root_cannot_be_retried_or_accepted(self) -> None:
        self.root.rmdir()
        for status, diagnostic in ((1, self.vanished), (0, "")):
            with self.subTest(status=status):
                self.du.reset_mock()
                self.du.return_value = (status, self.clean, diagnostic)
                with self.assertRaises(ProbeError):
                    self.budget._measure()
                self.du.assert_called_once_with()
                self.sleep.assert_not_called()
                self.assertEqual(self.budget.samples, 0)

    def test_symlink_cannot_substitute_for_the_store_root(self) -> None:
        self.root.rmdir()
        self.root.symlink_to(self.root.parent, target_is_directory=True)
        self.du.return_value = (0, self.clean, "")
        with self.assertRaisesRegex(ProbeError, "store root"):
            self.budget._measure()
        self.du.assert_called_once_with()
        self.sleep.assert_not_called()
        self.assertEqual(self.budget.samples, 0)

    def test_clean_exit_requires_one_valid_count_for_the_exact_store(self) -> None:
        for stdout in (
            "",
            self.clean.rstrip("\n"),
            self.clean.replace("\n", "\r\n"),
            f"bad\t{self.root}\n",
            f"-1\t{self.root}\n",
            "4096\n",
            f"4096\t{self.root}-other\n",
            f"{self.clean}{self.clean}",
        ):
            with self.subTest(stdout=stdout):
                self.du.reset_mock()
                self.du.return_value = (0, stdout, "")
                with self.assertRaisesRegex(ProbeError, "no byte count"):
                    self.budget._measure()
                self.du.assert_called_once_with()
                self.sleep.assert_not_called()
                self.assertEqual(self.budget.samples, 0)

    def test_over_budget_clean_count_fails_even_after_transient_recovery(self) -> None:
        self.du.side_effect = [(1, self.clean, self.vanished), (0, f"4097\t{self.root}\n", "")]
        with self.assertRaisesRegex(ProbeError, "exceeded"), self.budget:
            self.fail("oversized store must fail before nested work")
        self.assertEqual(self.du.call_count, 2)
        self.sleep.assert_called_once_with(0.1)
        check = self.ctx.checks[-1]
        self.assertEqual(check["status"], "failed")
        self.assertEqual(check["samples"], 1)
        self.assertEqual(check["overshootBytes"], 1)
        self.assertEqual(check["sampleInitialRetryDelaySeconds"], 0.1)


if __name__ == "__main__":
    unittest.main()
