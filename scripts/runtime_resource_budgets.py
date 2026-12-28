"""Resource admission and readback for isolated nested Docker runtime probes."""

# Fixed argv and task-owned paths are intentional; explicit evidence errors are useful here.
# ruff: noqa: EM101, EM102, S603, SLF001, TRY003, TRY301

from __future__ import annotations

import codecs
import os
import re
import signal
import subprocess
import threading
import time
from contextvars import ContextVar
from pathlib import Path
from typing import TYPE_CHECKING, Self

from scripts.runtime_tests import ProbeError

if TYPE_CHECKING:
    from contextvars import Token
    from types import TracebackType

    from scripts.runtime_tests import RuntimeContext

CPU_LIMIT = 2
MEMORY_LIMIT_BYTES = 4 * 1024**3
PIDS_LIMIT = 512
STORE_LIMIT_BYTES = 12 * 1024**3
STORE_POLL_SECONDS = 2.0
STORE_SAMPLE_TIMEOUT_SECONDS = 5
STORE_SAMPLE_ATTEMPTS = 4
STORE_SAMPLE_RETRY_DELAY_SECONDS = 0.05
DEBIAN_11_VFS_IMAGE = "docker-debian-11-conformance-rootless"
DEBIAN_11_VFS_RETRY_DELAYS = (0.1, 0.25, 0.5)
SYSTEMD_CONFORMANCE_IMAGES = frozenset({"docker-29-8-1-conformance-rootless", DEBIAN_11_VFS_IMAGE})
_DU_VANISHED_PATH = re.compile(r"du: cannot (?:access|read directory) ([ -~]+): No such file or directory")
_DU_DOUBLE_QUOTED = re.compile(r'"([^"\\$`]+)"')
_DU_QUOTED_PART = re.compile(r"'([^']*)'|(\\')|\$'((?:\\(?:[abfnrtv]|0[0-3][0-7]|177|[23][0-7]{2}))+)'")
_conformance_budget: ContextVar[IsolatedStoreDiskBudget | None] = ContextVar("conformance_disk_budget", default=None)


def checkpoint_conformance_store(ctx: RuntimeContext) -> None:
    """Use the already admitted sampler for this exact fixture invocation."""
    budget = _conformance_budget.get()
    if budget is None or budget.ctx is not ctx:
        raise ProbeError("conformance probe has no disk budget for this invocation")
    budget.checkpoint()


def outer_container_limits() -> tuple[str, ...]:
    """Bound the whole inner daemon and its nested workloads with one outer cgroup."""
    return (
        "--cpus",
        str(CPU_LIMIT),
        "--memory",
        str(MEMORY_LIMIT_BYTES),
        "--pids-limit",
        str(PIDS_LIMIT),
        "--cgroupns",
        "private",
    )


def verify_outer_container_limits(ctx: RuntimeContext, container: str) -> None:
    """Read effective cgroup v2 limits inside the outer container; fail closed."""
    raw = ctx.exec(
        "read outer Docker cgroup limits",
        container,
        "sh",
        "-euc",
        "cat /sys/fs/cgroup/cpu.max /sys/fs/cgroup/memory.max /sys/fs/cgroup/pids.max",
    )
    requested = {"cpus": CPU_LIMIT, "memoryBytes": MEMORY_LIMIT_BYTES, "pids": PIDS_LIMIT}
    try:
        cpu, memory, pids = raw.splitlines()
        quota_text, period_text = cpu.split()
        quota, period = int(quota_text), int(period_text)
        memory_bytes, pid_count = int(memory), int(pids)
        if not (0 < quota <= CPU_LIMIT * period and period > 0):
            raise ValueError("CPU quota exceeds the requested limit")
        if not (0 < memory_bytes <= MEMORY_LIMIT_BYTES):
            raise ValueError("memory limit exceeds the requested limit")
        if not (0 < pid_count <= PIDS_LIMIT):
            raise ValueError("PID limit exceeds the requested limit")
    except ValueError as error:
        ctx.checks.append(
            {
                "name": "outer Docker resource limits",
                "status": "failed",
                "requested": requested,
                "readback": raw,
                "error": str(error),
            }
        )
        raise ProbeError(f"outer Docker cgroup limits were not enforced: {error}") from error
    ctx.checks.append(
        {
            "name": "outer Docker resource limits",
            "status": "passed",
            "requested": requested,
            "readback": {"cpuQuota": quota, "cpuPeriod": period, "memoryBytes": memory_bytes, "pids": pid_count},
        }
    )


def _unquote_du_path(quoted: str) -> str:
    # GNU du uses shell-escape quoting in the C locale. Parse only literal segments and its byte escapes.
    double_quoted = _DU_DOUBLE_QUOTED.fullmatch(quoted)
    if double_quoted is not None:
        return double_quoted[1]
    path = bytearray()
    position = 0
    while position < len(quoted):
        part = _DU_QUOTED_PART.match(quoted, position)
        if part is None:
            return ""
        literal, apostrophe, escapes = part.groups()
        if literal is not None:
            path.extend(literal.encode("ascii"))
        elif apostrophe is not None:
            path.extend(b"'")
        else:
            path.extend(codecs.escape_decode(escapes.encode("ascii"))[0])
        position = part.end()
    return os.fsdecode(bytes(path)) if b"\x00" not in path else ""


def _is_vanished_store_descendant(diagnostic: str, root: Path) -> bool:
    match = _DU_VANISHED_PATH.fullmatch(diagnostic)
    if match is None:
        return False
    decoded = _unquote_du_path(match[1])
    if not decoded:
        return False
    path = Path(decoded)
    return path != root and ".." not in path.parts and path.is_relative_to(root)


class IsolatedStoreDiskBudget:
    """Observe a task-owned Podman store; this is admission, not a hard quota."""

    def __init__(
        self,
        ctx: RuntimeContext,
        *,
        limit_bytes: int = STORE_LIMIT_BYTES,
        poll_seconds: float = STORE_POLL_SECONDS,
    ) -> None:
        """Keep all measurements scoped to this invocation's isolated store."""
        self.ctx = ctx
        self.limit_bytes = limit_bytes
        self.poll_seconds = poll_seconds
        self.peak_bytes = 0
        self.samples = 0
        self.transient_retries = 0
        self._debian_11_vfs = getattr(ctx, "name", None) == DEBIAN_11_VFS_IMAGE
        self._error: str | None = None
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._poll, name="isolated-docker-disk-budget", daemon=True)
        self._conformance_token: Token[IsolatedStoreDiskBudget | None] | None = None

    def _du_once(self) -> tuple[int, str, str]:
        command = [
            *self.ctx._sudo,
            "timeout",
            "--signal=KILL",
            f"{STORE_SAMPLE_TIMEOUT_SECONDS}s",
            "du",
            "--summarize",
            "--one-file-system",
            "--block-size=1",
            "--",
            str(self.ctx.directory),
        ]
        try:
            process = subprocess.Popen(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=not self._debian_11_vfs,
                start_new_session=True,
                env={**os.environ, "LC_ALL": "C"},
            )
        except OSError as error:
            raise ProbeError(f"isolated Docker store disk measurement failed: {error}") from error
        try:
            stdout, stderr = process.communicate(timeout=STORE_SAMPLE_TIMEOUT_SECONDS + 3)
        except subprocess.TimeoutExpired as error:
            raise ProbeError(
                f"isolated Docker store disk measurement timed out after {STORE_SAMPLE_TIMEOUT_SECONDS}s"
            ) from error
        finally:
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except PermissionError:
                    try:
                        subprocess.run(
                            [*self.ctx._sudo, "kill", "-KILL", "--", f"-{process.pid}"],
                            capture_output=True,
                            check=False,
                            timeout=3,
                        )
                    except (OSError, subprocess.TimeoutExpired) as error:
                        raise ProbeError(f"could not stop isolated disk sampler process group: {error}") from error
                except ProcessLookupError:
                    pass
                try:
                    process.communicate(timeout=3)
                except subprocess.TimeoutExpired as error:
                    raise ProbeError("could not reap isolated disk sampler process group") from error
        if isinstance(stdout, bytes) and isinstance(stderr, bytes):
            # Keep raw line endings for framing checks. GNU du escapes non-ASCII diagnostic bytes.
            try:
                return process.returncode, stdout.decode("utf-8"), stderr.decode("ascii")
            except UnicodeDecodeError as error:
                raise ProbeError("isolated Docker store disk measurement returned invalid encoding") from error
        return process.returncode, stdout, stderr

    def _debian_11_vfs_count_text(self, stdout: str, stderr: str) -> str:
        if stderr:
            raise ProbeError(f"isolated Docker store disk measurement produced diagnostics: {stderr.strip()}")
        root = self.ctx.directory
        if not root.is_dir(follow_symlinks=False):
            raise ProbeError(f"isolated Docker store root is missing or not a directory: {root}")
        line, newline, trailing = stdout.partition("\n")
        count, _, reported_root = line.partition("\t")
        if not newline or trailing or not count.isascii() or not count.isdecimal() or reported_root != str(root):
            raise ValueError("expected one byte count for the isolated store root")
        return count

    def _retryable_debian_11_vfs_diagnostics(self, stderr: str) -> bool:
        root = self.ctx.directory
        return (
            stderr.endswith("\n")
            and root.is_dir(follow_symlinks=False)
            and all(_is_vanished_store_descendant(line, root) for line in stderr[:-1].split("\n"))
        )

    def _measure(self) -> None:
        for attempt in range(STORE_SAMPLE_ATTEMPTS):
            status, stdout, stderr = self._du_once()
            if status == 0:
                break
            if status == 1 and attempt < STORE_SAMPLE_ATTEMPTS - 1:
                if self._debian_11_vfs:
                    retry = self._retryable_debian_11_vfs_diagnostics(stderr)
                    delay = DEBIAN_11_VFS_RETRY_DELAYS[attempt]
                else:
                    diagnostics = [line for line in stderr.splitlines() if line.strip()]
                    retry = bool(diagnostics) and all("No such file or directory" in line for line in diagnostics)
                    delay = STORE_SAMPLE_RETRY_DELAY_SECONDS * 2**attempt
                if retry:
                    self.transient_retries += 1
                    time.sleep(delay)
                    continue
            raise ProbeError(f"isolated Docker store disk measurement failed (exit {status}): {stderr.strip()}")
        try:
            if self._debian_11_vfs:
                count = self._debian_11_vfs_count_text(stdout, stderr)
            else:
                count = stdout.split(maxsplit=1)[0]
            size = int(count)
        except (IndexError, ValueError) as error:
            raise ProbeError("isolated Docker store disk measurement returned no byte count") from error
        self.samples += 1
        self.peak_bytes = max(self.peak_bytes, size)

    def _poll(self) -> None:
        while not self._stop.wait(self.poll_seconds):
            try:
                self._measure()
            except Exception as error:  # noqa: BLE001 - report unexpected sampler failures in runtime evidence.
                self._error = f"{type(error).__name__}: {error}"
                return
            if self.peak_bytes > self.limit_bytes:
                return

    def _record(self) -> None:
        exceeded = self.peak_bytes > self.limit_bytes
        self.ctx.checks.append(
            {
                "name": "isolated Docker store disk budget",
                "status": "failed" if exceeded or self._error else "passed",
                "limitBytes": self.limit_bytes,
                "peakBytes": self.peak_bytes,
                "overshootBytes": max(0, self.peak_bytes - self.limit_bytes),
                "pollIntervalSeconds": self.poll_seconds,
                "sampleTimeoutSeconds": STORE_SAMPLE_TIMEOUT_SECONDS,
                "sampleMaxAttempts": STORE_SAMPLE_ATTEMPTS,
                "sampleInitialRetryDelaySeconds": (
                    DEBIAN_11_VFS_RETRY_DELAYS[0] if self._debian_11_vfs else STORE_SAMPLE_RETRY_DELAY_SECONDS
                ),
                "samples": self.samples,
                "transientRetries": self.transient_retries,
                "error": self._error,
            }
        )

    def _failure(self) -> ProbeError | None:
        if self._error:
            return ProbeError(self._error)
        if self.peak_bytes > self.limit_bytes:
            return ProbeError(
                f"isolated Docker store exceeded {self.limit_bytes} byte budget "
                f"(observed {self.peak_bytes}); preserving store for cleanup evidence"
            )
        return None

    def checkpoint(self) -> None:
        """Stop new nested work after any failed disk observation."""
        failure = self._failure()
        if failure is not None:
            raise failure

    def __enter__(self) -> Self:
        """Reject an oversized store before any nested Docker work begins."""
        try:
            self._measure()  # Admission before saving the offline fixture or starting the daemon.
        except ProbeError as error:
            self._error = str(error)
            self._record()
            raise
        failure = self._failure()
        if failure is not None:
            self._record()
            raise failure
        self._thread.start()
        if getattr(self.ctx, "name", None) in SYSTEMD_CONFORMANCE_IMAGES:
            self._conformance_token = _conformance_budget.set(self)
        return self

    def __exit__(
        self, error_type: type[BaseException] | None, _error: BaseException | None, _traceback: TracebackType | None
    ) -> None:
        """Record the peak and fail if the budget was exceeded or unreadable."""
        try:
            self._stop.set()
            self._thread.join()
            try:
                self._measure()
            except ProbeError as error:
                self._error = str(error)
            self._record()
            failure = self._failure()
            if failure is not None and error_type is None:
                raise failure
        finally:
            if self._conformance_token is not None:
                _conformance_budget.reset(self._conformance_token)
                self._conformance_token = None
