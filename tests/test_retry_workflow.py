"""Exercise the retry workflow's publication-only failure gate."""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml


class RetryEligibilityTests(unittest.TestCase):
    @staticmethod
    def _workflow_script() -> str:
        workflow = yaml.safe_load(Path(".github/workflows/retry-failed-publish-jobs.yml").read_text(encoding="utf-8"))
        return str(workflow["jobs"]["retry-failed-jobs"]["steps"][0]["run"])

    def _run_retry(self, failed_jobs: str) -> tuple[bool, bool]:
        with tempfile.TemporaryDirectory() as temporary_directory:
            directory = Path(temporary_directory)
            gh = directory / "gh"
            gh.write_text(
                "#!/bin/bash\n"
                'case "$*" in\n'
                "  *'/jobs?filter=latest&per_page=100'*) : > \"${READ_MARKER}\"; printf '%s\\n' \"${FAILED_JOBS}\" ;;\n"
                "  *'/rerun-failed-jobs'*) touch \"${RETRY_MARKER}\" ;;\n"
                "  *) printf '1\\tcompleted\\tfailure\\n' ;;\n"
                "esac\n",
                encoding="utf-8",
            )
            gh.chmod(0o755)
            sleep = directory / "sleep"
            sleep.write_text('#!/bin/sh\ntouch "${WAIT_MARKER}"\n', encoding="utf-8")
            sleep.chmod(0o755)
            marker = directory / "retried"
            read_marker = directory / "queried"
            wait_marker = directory / "waited"
            env = {
                "PATH": os.defpath,
                "BASH_ENV": "/dev/null",
                "FAILED_ATTEMPT": "1",
                "FAILED_JOBS": failed_jobs,
                "GITHUB_REPOSITORY": "Strukturpiloten/containers",
                "READ_MARKER": str(read_marker),
                "RETRY_MARKER": str(marker),
                "WAIT_MARKER": str(wait_marker),
                "RUN_ID": "100",
            }
            result = subprocess.run(  # noqa: S603
                [
                    "/bin/bash",
                    "-c",
                    'export PATH="$1"\n' + self._workflow_script(),
                    "retry-fixture",
                    f"{directory}:{os.defpath}",
                ],
                capture_output=True,
                check=False,
                env=env,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(read_marker.exists(), result.stderr)
            return wait_marker.exists(), marker.exists()

    def test_nested_publication_and_release_failures_are_retried(self) -> None:
        self.assertEqual(
            self._run_retry("Publish example / Publish image\nPublish example / Finalize release"), (True, True)
        )

    def test_legacy_publication_job_is_retried(self) -> None:
        self.assertEqual(self._run_retry("Publish example\nFinalize release example"), (True, True))

    def test_build_or_validation_failure_prevents_blanket_retry(self) -> None:
        self.assertEqual(
            self._run_retry("Publish example / Publish image\nPublish example / Build amd64"), (False, False)
        )
        self.assertEqual(self._run_retry("Plan image builds"), (False, False))

    def test_mixed_schedule_failure_set_skips_before_waiting(self) -> None:
        failed = (
            "Publish podman-ubuntu-26.04-rootful / Publish image",
            "Publish podman-ubuntu-26.04-rootless / Publish image",
            "Publish docker-24-rootful / Build arm64",
        )
        self.assertEqual(self._run_retry("\n".join(failed)), (False, False))


if __name__ == "__main__":
    unittest.main()
