"""Live leaf-default and PID enforcement checks for the two systemd fixtures."""

# Fixed guest paths, owned names and precise errors are part of the evidence contract.
# ruff: noqa: EM101, TRY003
from __future__ import annotations

import json
import math
import re
import sys
import time
from pathlib import PurePosixPath
from typing import TYPE_CHECKING

from scripts.runtime_docker_conformance import DEBIAN_11_CONFORMANCE, _user
from scripts.runtime_resource_budgets import PIDS_LIMIT, checkpoint_conformance_store
from scripts.runtime_tests import MAX_LOG, ProbeError

if TYPE_CHECKING:
    from scripts.runtime_tests import RuntimeContext

CONTROL_PREFIX = "docker-conformance-pids-"
HOLD_SECONDS = 12  # The worker's unchanged alarm starts in the guest during START.
CONTAINER_ID = re.compile(r"[a-f0-9]{64}")
IMAGE_ID = re.compile(r"sha256:[a-f0-9]{64}")
CONTAINER_NAME = re.compile(r"/[A-Za-z0-9][A-Za-z0-9_.-]*")


HELD_CONTEXT = r"""
export LC_ALL=C HOME=/home/docker XDG_RUNTIME_DIR=/run/user/1000
export DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus
pid=$1 id=$2 expected=$3 outer_cap=${4:-}
case "$pid" in ''|*[!0-9]*) exit 1 ;; esac
unit="docker-$id.scope"
uid_slice=/user.slice/user-1000.slice
manager="$uid_slice/user@1000.service"
membership() { sed -n 's/^0:://p' "/proc/$pid/cgroup"; }
generation() {
    row=$(cat "/proc/$pid/stat") || return 1
    # Field 22, counting after the comm field, which may contain spaces and parentheses.
    printf '%s\n' "${row##*) }" | cut -d ' ' -f 20
}
show_user() { runuser -u dockertest -- systemctl --user show "$@" --value; }
read_binding() {
    started=$(generation) || return 1
    case "$started" in ''|*[!0-9]*) return 1 ;; esac
    path=$(membership) || return 1
    case "$path" in
        *//*|*/./*|*/../*|*[![:graph:]]*) return 1 ;;
        /*/"$unit") ;;
        *) return 1 ;;
    esac
    if [ -n "$outer_cap" ]; then
        case "$path" in "$manager/"*/"$unit") ;; *) return 1 ;; esac
    fi
    leaf="/sys/fs/cgroup$path"
    root_object=$(stat -c '%d:%i' /sys/fs/cgroup) || return 1
    inode=$(stat -c '%d:%i' "$leaf") || return 1
    joined=$(show_user "$unit" --property=ControlGroup) || return 1
    procs=$(cat "$leaf/cgroup.procs") || return 1
    current_path=$(membership) || return 1
    current_start=$(generation) || return 1
    current_inode=$(stat -c '%d:%i' "$leaf") || return 1
    current_root=$(stat -c '%d:%i' /sys/fs/cgroup) || return 1
    test "$joined" = "$path" && test "$current_path" = "$path" && test "$procs" = "$pid" &&
        test "$current_start" = "$started" && test "$current_inode" = "$inode" &&
        test "$current_root" = "$root_object" && test "${inode%:*}" = "${root_object%:*}" || return 1
    binding="bound id=$id pid=$pid cgroup=$path start=$started inode=$inode root=$root_object"
}
"""

READ_DOCKER_CAP = r"""
read_docker_cap() {
    service_tasks=$(show_user docker.service --property=TasksMax) || return 1
    test "$service_tasks" = 168 || return 1
    service_path=$(show_user docker.service --property=ControlGroup) || return 1
    case "$service_path" in
        *//*|*/./*|*/../*|*[![:graph:]]*) return 1 ;;
        "$manager"/docker.service|"$manager"/*/docker.service) ;;
        *) return 1 ;;
    esac
    service_cap=$(cat "/sys/fs/cgroup$service_path/pids.max") || return 1
    test "$service_cap" = 168 || return 1
    service_sample="$service_tasks $service_path $service_cap"
}
"""

BIND_HELD = (
    HELD_CONTEXT
    + r"""
read_binding
printf '%s\n' "$binding"
"""
)

# Keep the separately authenticated binding even when a policy read refuses.
READ_HELD = (
    HELD_CONTEXT
    + READ_DOCKER_CAP
    + r"""
read_caps() {
    parent=${leaf%/*}
    while :; do
        # A true hierarchy root can lack pids.max. The Debian guest root must expose its exact cap.
        if [ "$parent" = /sys/fs/cgroup ] && [ ! -e "$parent/pids.max" ] && [ ! -L "$parent/pids.max" ]; then
            test -z "$outer_cap" || return 1
            printf 'ancestor %s pids.max=absent hierarchy-root\n' "$parent"
            break
        fi
        cap=$(cat "$parent/pids.max") || return 1
        case "$cap" in
            max) ;;
            ''|*[!0-9]*) return 1 ;;
        esac
        if [ -n "$outer_cap" ]; then
            case "$parent" in
                /sys/fs/cgroup) test "$cap" = "$outer_cap" || return 1 ;;
                "/sys/fs/cgroup$uid_slice") test "$cap" = 168 || return 1 ;;
                "/sys/fs/cgroup$manager") test "$cap" = max || return 1 ;;
            esac
        fi
        printf 'ancestor %s pids.max=%s\n' "$parent" "$cap"
        test "$parent" != /sys/fs/cgroup || break
        parent=${parent%/*}
    done
}
check_leaf_policy() {
    default_tasks=$(show_user --property=DefaultTasksMax) || return 1
    test "$default_tasks" = infinity || return 1
    tasks=$(show_user "$unit" --property=TasksMax) || return 1
    case "$expected:$tasks" in max:infinity|16:16|64:64) ;; *) return 1 ;; esac
    maximum=$(cat "$leaf/pids.max") || return 1
    count=$(cat "$leaf/pids.current") || return 1
    test "$maximum" = "$expected" && test "$count" = 1 || return 1
    for child in "$leaf"/*/; do test ! -d "$child" || return 1; done
}
check_event_mode() {
    # The worker opens this exact path in its own mount namespace.
    counter="/proc/$pid/root/sys/fs/cgroup/pids.events.local"
    worker_counter=$(stat -Lc '%d:%i' "$counter") || return 1
    held_counter=$(stat -c '%d:%i' "$leaf/pids.events.local") || return 1
    counter_fs=$(stat -f -c %t "$counter") || return 1
    test "$worker_counter" = "$held_counter" && test "$counter_fs" = 63677270 || return 1
    record=$(sed -n '\|^[^ ]* [^ ]* [^ ]* [^ ]* /sys/fs/cgroup\(/pids\.events\.local\)\{0,1\} |p' \
        "/proc/$pid/mountinfo") || return 1
    case "$record" in ''|*'
'*) return 1 ;; esac
    case "$record" in *' - '*) ;; *) return 1 ;; esac
    IFS=' ' read -r mount_id parent_id device mount_root target mount_opts optional <<EOF || return 1
${record%% - *}
EOF
    IFS=' ' read -r fs source super_opts trailing <<EOF || return 1
${record#* - }
EOF
    test "$target" = /sys/fs/cgroup && test "$fs" = cgroup2 && test -n "$mount_opts" &&
        test -n "$super_opts" && test -z "$trailing" || return 1
    case ",$mount_opts,$super_opts," in *,pids_localevents,*) return 1 ;; esac
    counter_row=$(cat "$counter") || return 1
    case "$counter_row" in 'max '*) counter_value=${counter_row#max } ;; *) return 1 ;; esac
    case "$counter_value" in ''|*[!0-9]*) return 1 ;; esac
}
read_binding
test "$binding" = "$5"
check_leaf_policy
ancestors=$(read_caps)
if [ -n "$outer_cap" ]; then
    read_docker_cap
    initial_service=$service_sample
fi
current_caps=$(read_caps)
test "$current_caps" = "$ancestors"
check_leaf_policy
if [ -n "$outer_cap" ]; then
    read_docker_cap
    test "$service_sample" = "$initial_service"
fi
check_event_mode
read_binding
test "$binding" = "$5"
printf 'held id=%s pid=%s cgroup=%s manager=infinity tasks=%s leaf=%s\n' "$id" "$pid" "$path" "$tasks" "$expected"
printf '%s\n' "$ancestors"
if [ -n "$outer_cap" ]; then printf 'guest Docker service %s pids.max=168\n' "$service_path"; fi
printf 'events cgroup2 pids.events.local mount=%s super=%s\n' "$mount_opts" "$super_opts"
"""
)

DEBIAN_POLICY = (
    r"""
policy=/etc/systemd/user.conf.d/90-dockerlens-pids-leaf.conf
test -f "$policy"
test ! -L "$policy"
owner_mode=$(stat -c '%u:%g %a' "$policy")
test "$owner_mode" = '0:0 644'
printf '[Manager]\nDefaultTasksMax=infinity\n' | cmp - "$policy"
export LC_ALL=C HOME=/home/docker XDG_RUNTIME_DIR=/run/user/1000
export DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus
show_user() { runuser -u dockertest -- systemctl --user show "$@" --value; }
manager=/user.slice/user-1000.slice/user@1000.service
"""
    + READ_DOCKER_CAP
    + r"""
default_tasks=$(show_user --property=DefaultTasksMax)
test "$default_tasks" = infinity
read_docker_cap
printf 'guest user manager DefaultTasksMax=%s\n' "$default_tasks"
printf 'guest Docker service %s pids.max=168\n' "$service_path"
"""
)


CENSUS = r"""
failed=0
if remaining=$(docker ps -aq --filter "name=^/$1$") && test -z "$remaining"; then
    echo 'name absent'
else
    echo 'name absence unverified' >&2
    failed=1
fi
if [ -n "$2" ]; then
    if remaining=$(docker ps -aq --filter "id=$2") && test -z "$remaining"; then
        echo 'ID absent'
    else
        echo 'ID absence unverified' >&2
        failed=1
    fi
fi
exit "$failed"
"""

# Absence is established by a checked listing of a searchable parent in the
# authenticated cgroup view. A failed lookup alone also covers access errors.
LEAF_ABSENCE = r"""
export LC_ALL=C
root=/sys/fs/cgroup
path=$1 leaf_object=$2 root_object=$3
test ! -L "$root"
visible_root=$(stat -c '%d:%i' "$root")
test "$visible_root" = "$root_object"
parent=$root
remaining=${path#/}
while [ -n "$remaining" ]; do
    part=${remaining%%/*}
    case "$part" in ''|.|..) exit 1 ;; esac
    test -d "$parent"; test -x "$parent"; test ! -L "$parent"
    parent_object=$(stat -c '%d:%i' "$parent")
    test "${parent_object%:*}" = "${root_object%:*}"
    child="$parent/$part"
    test ! -L "$child"
    if [ -d "$child" ]; then
        test "$remaining" != "$part"
        parent=$child
        remaining=${remaining#*/}
        continue
    fi
    test ! -e "$child"
    entries=$(ls -A --quoting-style=literal -- "$parent")
    case "
$entries
" in *"
$part
"*) exit 1 ;; esac
    current_parent=$(stat -c '%d:%i' "$parent")
    current_root=$(stat -c '%d:%i' "$root")
    test "$current_parent" = "$parent_object"; test "$current_root" = "$root_object"
    test ! -e "$child"; test ! -L "$child"
    printf 'leaf absent root=%s inode=%s\n' "$root_object" "$leaf_object"
    exit 0
done
exit 1
"""


def _cleanup(  # noqa: PLR0913 - keep authorization distinct from the ID and leaf used by the censuses.
    ctx: RuntimeContext,
    container: str,
    case: str,
    owned_id: str,
    leaf: tuple[str, str, str] | None,
    *,
    conflict: bool,
    start_attempted: bool,
) -> None:
    problems = []
    if owned_id and not conflict:
        try:
            _user(
                ctx, container, f"remove owned PID control ({case})", "docker", "rm", "--force", "--volumes", owned_id
            )
        except (ProbeError, OSError, UnicodeError) as error:
            problems.append(f"removal unconfirmed: {error}")
    else:
        problems.append("ownership unverified or conflicting, delegated to outer teardown")
    try:
        _user(
            ctx,
            container,
            f"verify PID control cleanup ({case})",
            "sh",
            "-euc",
            CENSUS,
            "--",
            f"{CONTROL_PREFIX}{case}",
            owned_id,
        )
    except (ProbeError, OSError, UnicodeError) as error:
        problems.append(f"container absence unverified: {error}")
    if leaf:
        path, leaf_object, root_object = leaf
        try:
            ctx.exec(
                f"verify owned PID leaf cleanup ({case})",
                container,
                "sh",
                "-euc",
                LEAF_ABSENCE,
                "--",
                path,
                leaf_object,
                root_object,
            )
        except (ProbeError, OSError, UnicodeError) as error:
            problems.append(f"leaf absence unverified: {error}")
    elif start_attempted:
        problems.append("leaf custody unavailable after START was issued, delegated to outer teardown")
    if problems:
        ctx.checks.append({"name": f"PID control cleanup ({case})", "status": "failed", "errors": problems})
        message = "; ".join(problems)
        raise ProbeError(message)


class _IdentityConflictError(ProbeError):
    """The daemon reported a well-formed identity that conflicts with CREATE custody."""


def _receipt(output: str) -> str:
    if len(output) > MAX_LOG or not output.isascii():
        raise ProbeError("PID control returned oversized or non-ASCII evidence")
    return output


def _inspect_state(output: str, identity: tuple[str, str, str], limit: str | None) -> tuple[int, bool, str]:
    try:
        fields = json.loads(_receipt(output))
    except (ValueError, RecursionError) as error:
        raise ProbeError("PID control returned malformed Engine inspect evidence") from error
    if not isinstance(fields, list):
        raise ProbeError("PID control returned incomplete Engine inspect evidence")
    values = fields[: len(identity)]
    for actual, expected, pattern in zip(values, identity, (CONTAINER_ID, CONTAINER_NAME, IMAGE_ID), strict=False):
        if isinstance(actual, str) and pattern.fullmatch(actual) and actual != expected:
            raise _IdentityConflictError("PID control container or image identity mismatch")
    if tuple(values) != identity:
        raise ProbeError("PID control returned malformed Engine identity")
    try:
        configured, pid, running, started = fields[len(identity) :]
    except ValueError as error:
        raise ProbeError("PID control returned malformed Engine worker evidence") from error
    configured_matches = (
        configured is None if limit in {None, "-1"} else type(configured) is int and configured == int(limit)
    )
    if not configured_matches or type(pid) is not int or not 0 <= pid <= 2**31 - 1 or type(running) is not bool:
        raise ProbeError("PID control configured state or worker mismatch")
    if not isinstance(started, str) or not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?(?:Z|[+-][0-9]{2}:[0-9]{2})",
        started,
    ):
        raise ProbeError("PID control returned malformed worker start time")
    return pid, running, started


def _remaining(deadline: float, timeout: int) -> int:
    remaining = min(math.floor(deadline - time.monotonic()), timeout)
    if remaining <= 0:
        raise ProbeError("PID control exceeded its held worker deadline")
    return remaining


def _bound_leaf(output: str, identity: str, pid: int) -> tuple[str, str, str]:
    binding = re.fullmatch(
        rf"bound id={identity} pid={pid} cgroup=(/[!-~]+/docker-{identity}\.scope) "
        r"start=[0-9]{1,20} inode=([0-9]{1,20}:[0-9]{1,20}) root=([0-9]{1,20}:[0-9]{1,20})",
        _receipt(output),
    )
    if binding is None or any(part in {"", ".", ".."} for part in binding[1][1:].split("/")):
        raise ProbeError("PID control lacks authenticated leaf custody")
    if binding[2].split(":", 1)[0] != binding[3].split(":", 1)[0]:
        raise ProbeError("PID control leaf device differs from its cgroup root")
    return binding[1], binding[2], binding[3]


def _check_held_receipt(  # noqa: PLR0913 - keep observed fields distinct from fixture expectations.
    output: str, identity: str, pid: int, leaf: str, expected: str, *, debian: bool
) -> None:
    tasks = "infinity" if expected == "max" else expected
    first, *rows = _receipt(output).split("\n")
    if first != f"held id={identity} pid={pid} cgroup={leaf} manager=infinity tasks={tasks} leaf={expected}":
        raise ProbeError("PID control lacks joined leaf evidence")
    events = re.fullmatch(
        r"events cgroup2 pids\.events\.local mount=([a-zA-Z0-9_,=-]+) super=([a-zA-Z0-9_,=-]+)",
        rows.pop() if rows else "",
    )
    if events is None or any(
        option in {"", "pids_localevents"} for flags in events.groups() for option in flags.split(",")
    ):
        raise ProbeError("PID control lacks unambiguous enforcing-leaf event mode evidence")
    parents = [f"/sys/fs/cgroup{str(path).removesuffix('/')}" for path in PurePosixPath(leaf).parents]
    if debian and (
        not rows
        or not re.fullmatch(
            r"guest Docker service /user\.slice/user-1000\.slice/user@1000\.service(?:/[!-~]+)?/docker\.service "
            r"pids\.max=168",
            rows.pop(),
        )
    ):
        raise ProbeError("PID control lacks Docker service cap evidence")
    if len(rows) != len(parents):
        raise ProbeError("PID control lacks a complete ancestor readback")
    root = "/sys/fs/cgroup"
    uid_slice = f"{root}/user.slice/user-1000.slice"
    required_caps = {root: str(PIDS_LIMIT), uid_slice: "168", f"{uid_slice}/user@1000.service": "max"}
    for row, parent in zip(rows, parents, strict=True):
        caps = r"[0-9]{1,20}|max"
        if debian:
            caps = required_caps.get(parent, caps)
        elif parent == root:
            caps += "|absent hierarchy-root"
        if not re.fullmatch(rf"ancestor {re.escape(parent)} pids\.max=(?:{caps})", row):
            raise ProbeError("PID control returned malformed ancestor evidence")


def _case(  # noqa: C901, PLR0912, PLR0913, PLR0915, PLR0917 - keep CREATE, hold and closure in one scope.
    ctx: RuntimeContext, container: str, image: str, image_id: str, case: str, limit: str | None
) -> None:
    name = f"{CONTROL_PREFIX}{case}"
    expected = limit if limit in {"16", "64"} else "max"
    options = () if limit is None else ("--pids-limit", limit)
    owned_id = ""
    leaf = None
    conflict = False
    create_attempted = False
    start_attempted = False
    deadline: float | None = None

    def request(label: str, *args: str, retain_first: bool = False) -> str:
        nonlocal create_attempted, start_attempted
        checkpoint_conformance_store(ctx)
        timeout = _remaining(deadline, ctx.timeout) if deadline is not None else None
        create_attempted |= args[:2] == ("docker", "create")
        start_attempted |= args[:2] == ("docker", "start")
        try:
            output = _user(ctx, container, f"{label} ({case})", *args, timeout=timeout)
        except UnicodeError as error:
            raise ProbeError("PID control returned undecodable Engine evidence") from error
        if not retain_first:
            checkpoint_conformance_store(ctx)
        return _receipt(output)

    try:
        identity = request(
            "create PID control",
            "docker",
            "create",
            "--pull=never",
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
            retain_first=True,
        )
        if CONTAINER_ID.fullmatch(identity) is None:
            raise ProbeError("PID control returned no container ID")
        owned_id = identity
        checkpoint_conformance_store(ctx)
        expected_identity = (identity, f"/{name}", image_id)
        inspect = (
            "docker",
            "inspect",
            "--type=container",
            "--format",
            (
                "[{{json .Id}},{{json .Name}},{{json .Image}},{{json .HostConfig.PidsLimit}},"
                "{{.State.Pid}},{{.State.Running}},{{json .State.StartedAt}}]"
            ),
            identity,
        )
        created = request("read created PID control", *inspect, retain_first=True)
        pid, running, _started = _inspect_state(created, expected_identity, limit)
        checkpoint_conformance_store(ctx)
        if pid or running:
            raise ProbeError("PID control was running before START")
        deadline = time.monotonic() + HOLD_SECONDS
        request("start owned PID control", "docker", "start", identity)
        for _ in range(20):
            snapshot = request("read PID request and worker", *inspect, retain_first=True)
            pid, running, _started = _inspect_state(snapshot, expected_identity, limit)
            checkpoint_conformance_store(ctx)
            if not running or not pid:
                raise ProbeError("PID control stopped before childless hold")
            output = request("await held PID control", "docker", "logs", "--tail=2", identity)
            if output == "ready-childless":
                break
            if output:
                raise ProbeError("PID control returned malformed readiness evidence")
            time.sleep(0.1)
        else:
            raise ProbeError("PID control did not reach childless hold")
        debian = ctx.name == DEBIAN_11_CONFORMANCE
        args = (
            str(pid),
            identity,
            expected,
            str(PIDS_LIMIT) if debian else "",
        )
        checkpoint_conformance_store(ctx)
        binding = ctx.podman(
            f"bind held PID leaf ({case})",
            "exec",
            container,
            "sh",
            "-euc",
            BIND_HELD,
            "--",
            *args,
            timeout=_remaining(deadline, ctx.timeout),
        )
        leaf = _bound_leaf(binding, identity, pid)
        checkpoint_conformance_store(ctx)
        held = ctx.podman(
            f"verify held PID leaf and user manager ({case})",
            "exec",
            container,
            "sh",
            "-euc",
            READ_HELD,
            "--",
            *args,
            binding,
            timeout=_remaining(deadline, ctx.timeout),
        )
        checkpoint_conformance_store(ctx)
        _check_held_receipt(held, identity, pid, leaf[0], expected, debian=debian)
        rechecked = request("recheck held Engine identity", *inspect, retain_first=True)
        _inspect_state(rechecked, expected_identity, limit)
        checkpoint_conformance_store(ctx)
        ctx.assert_equal(
            f"PID control Engine identity and worker before release ({case})",
            rechecked,
            snapshot,
        )
        request("release held PID control", "docker", "kill", "--signal=USR1", identity)
        status = request("wait for PID control", "docker", "wait", identity)
        output = request("read PID enforcement facts", "docker", "logs", "--tail=2", identity)
        match = re.fullmatch(
            rf"ready-childless\npids limit={expected} acquired=([0-9]{{1,2}}) refused=([01]) "
            r"local-events=(0|[1-9][0-9]{0,18}) reuse=1",
            output,
        )
        finite = expected == "16"
        if (
            status != "0"
            or match is None
            or match[1] != ("15" if finite else "32")
            or match[2] != ("1" if finite else "0")
            or (match[3] != "0") != finite
        ):
            raise ProbeError("PID control lacks exact acquisition, local enforcement or reuse evidence")
        if time.monotonic() >= deadline:
            raise ProbeError("PID control exceeded its held worker deadline")
    except _IdentityConflictError:
        conflict = True
        raise
    finally:
        failure = sys.exception()
        if failure is not None:
            ctx.checks.append(
                {"name": f"PID control first failure ({case})", "status": "failed", "error": str(failure)}
            )
        if create_attempted:
            try:
                _cleanup(ctx, container, case, owned_id, leaf, conflict=conflict, start_attempted=start_attempted)
            except ProbeError as error:
                if failure is None:
                    raise
                if isinstance(failure, Exception):
                    message = f"{failure}; PID control cleanup failed: {error}"
                    raise ProbeError(message) from failure


def verify_pids(ctx: RuntimeContext, container: str, image: str) -> None:
    """Require default/max leaves and separate finite limits, sequentially and bounded."""
    checkpoint_conformance_store(ctx)
    if ctx.name == DEBIAN_11_CONFORMANCE:
        ctx.exec("read Debian PID policy and Docker service cap", container, "sh", "-euc", DEBIAN_POLICY)
        checkpoint_conformance_store(ctx)
    image_id = _user(
        ctx, container, "identify nested PID fixture image", "docker", "image", "inspect", "--format", "{{.Id}}", image
    )
    checkpoint_conformance_store(ctx)
    if IMAGE_ID.fullmatch(_receipt(image_id)) is None:
        raise ProbeError("PID control fixture image has no immutable ID")
    for case, limit in (("default", None), ("finite16", "16"), ("finite64", "64"), ("unlimited", "-1")):
        _case(ctx, container, image, image_id, case, limit)
