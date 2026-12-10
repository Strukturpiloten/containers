"""Live leaf-default and PID enforcement checks for the frozen upstream fixture."""

# Fixed guest paths, owned names and precise errors are part of the evidence contract.
# ruff: noqa: EM101, TRY003
from __future__ import annotations

import json
import re
import time
from typing import TYPE_CHECKING

from scripts.runtime_docker_conformance import _user
from scripts.runtime_tests import ProbeError

if TYPE_CHECKING:
    from scripts.runtime_tests import RuntimeContext


# Join the Engine PID, complete container ID, transient scope and held leaf.
# Read ancestors independently: an unlimited leaf remains inside finite budgets.
READ_HELD = r"""
pid=$1 id=$2 expected=$3
case "$pid" in ''|*[!0-9]*) exit 1 ;; esac
path=$(sed -n 's/^0:://p' "/proc/$pid/cgroup")
unit="docker-$id.scope"
case "$path" in
    *//*|*/./*|*/../*|*[![:graph:]]*) exit 1 ;;
    /*/"$unit") ;;
    *) exit 1 ;;
esac
export HOME=/home/docker XDG_RUNTIME_DIR=/run/user/1000
export DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus
show_user() { runuser -u dockertest -- systemctl --user show "$@" --value; }
test "$(show_user --property=DefaultTasksMax)" = infinity
test "$(show_user "$unit" --property=ControlGroup)" = "$path"
tasks=$(show_user "$unit" --property=TasksMax)
case "$expected:$tasks" in max:infinity|16:16|64:64) ;; *) exit 1 ;; esac
leaf="/sys/fs/cgroup$path"
test "$(cat "$leaf/pids.max")" = "$expected"
test "$(cat "$leaf/pids.current")" = 1
test "$(cat "$leaf/cgroup.procs")" = "$pid"
for child in "$leaf"/*/; do test ! -d "$child"; done
printf 'held id=%s pid=%s cgroup=%s manager=infinity tasks=%s leaf=%s\n' "$id" "$pid" "$path" "$tasks" "$expected"
parent=${leaf%/*}
while :; do
    # The actual hierarchy root may have no controller limit file. A delegated
    # namespace root can expose a real cap instead; retain that readback.
    if [ "$parent" = /sys/fs/cgroup ] && [ ! -e "$parent/pids.max" ] && [ ! -L "$parent/pids.max" ]; then
        printf 'ancestor %s pids.max=absent hierarchy-root\n' "$parent"
        break
    fi
    cap=$(cat "$parent/pids.max") || exit 1
    case "$cap" in
        max) ;;
        ''|*[!0-9]*) exit 1 ;;
    esac
    printf 'ancestor %s pids.max=%s\n' "$parent" "$cap"
    test "$parent" != /sys/fs/cgroup || break
    parent=${parent%/*}
done
"""


def _case(ctx: RuntimeContext, container: str, image: str, case: str, limit: str | None) -> None:
    name = f"docker-conformance-pids-{case}"
    expected = limit if limit in {"16", "64"} else "max"
    options = () if limit is None else ("--pids-limit", limit)
    try:
        identity = _user(
            ctx,
            container,
            f"start PID control ({case})",
            "docker",
            "run",
            "--detach",
            "--name",
            name,
            *options,
            "--memory",
            "64m",
            "--memory-swap",
            "64m",
            "--entrypoint",
            "/usr/local/bin/docker-pids-probe",
            image,
            expected,
        )
        if re.fullmatch(r"[a-f0-9]{64}", identity) is None:
            raise ProbeError("PID control returned no container ID")
        for _ in range(20):
            output = _user(ctx, container, f"await held PID control ({case})", "docker", "logs", identity)
            if output == "ready-childless":
                break
            time.sleep(0.1)
        else:
            raise ProbeError("PID control did not reach childless hold")
        configured, pid = json.loads(
            _user(
                ctx,
                container,
                f"read PID request and worker ({case})",
                "docker",
                "inspect",
                "--format",
                "[{{json .HostConfig.PidsLimit}},{{.State.Pid}}]",
                identity,
            )
        )
        # Docker inspect on this pinned guest reports null for both the omitted
        # flag and explicit -1. Finite requests must retain their exact integer.
        # Request argv and actual max-leaf/enforcement checks remain separate.
        configured_matches = (
            configured is None if limit in {None, "-1"} else type(configured) is int and configured == int(limit)
        )
        if not configured_matches or type(pid) is not int or pid <= 0:
            raise ProbeError("PID control configured state or worker mismatch")
        ctx.exec(
            f"join held PID leaf and user manager ({case})",
            container,
            "sh",
            "-euc",
            READ_HELD,
            "--",
            str(pid),
            identity,
            expected,
        )
        _user(ctx, container, f"release held PID control ({case})", "docker", "kill", "--signal=USR1", identity)
        status = _user(ctx, container, f"wait for PID control ({case})", "docker", "wait", identity)
        output = _user(ctx, container, f"read PID enforcement facts ({case})", "docker", "logs", identity)
        match = re.fullmatch(
            rf"ready-childless\npids limit={expected} acquired=(\d+) refused=([01]) local-events=(\d+) reuse=1",
            output,
        )
        finite = expected == "16"
        if (
            status != "0"
            or match is None
            or int(match[1]) != (15 if finite else 32)
            or int(match[2]) != int(finite)
            or (int(match[3]) > 0) != finite
        ):
            raise ProbeError("PID control lacks exact acquisition, local enforcement or reuse evidence")
    finally:
        _user(ctx, container, f"remove owned PID control ({case})", "docker", "rm", "--force", "--volumes", name)
        _user(
            ctx,
            container,
            f"verify PID control cleanup ({case})",
            "sh",
            "-euc",
            'remaining=$(docker ps -aq --filter "name=^/$1$"); test -z "$remaining"',
            "--",
            name,
        )


def verify_pids(ctx: RuntimeContext, container: str, image: str) -> None:
    """Require default/max leaves and separate finite limits, sequentially and bounded."""
    for case, limit in (("default", None), ("finite16", "16"), ("finite64", "64"), ("unlimited", "-1")):
        _case(ctx, container, image, case, limit)
