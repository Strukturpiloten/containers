"""Bounded producer checks for the two systemd rootless fixture images."""

# Fixed guest paths and synthetic resource names are part of the test contract.
# ruff: noqa: EM101, EM102, TRY003
from __future__ import annotations

import json
import re
import time
from typing import TYPE_CHECKING

from scripts.runtime_resource_budgets import SYSTEMD_CONFORMANCE_IMAGES, checkpoint_conformance_store
from scripts.runtime_tests import ProbeError

OOM_EXIT_CODE = 137
RESOURCE_PROBE = "/usr/local/bin/docker-resource-probe"
DEBIAN_11_CONFORMANCE = "docker-debian-11-conformance-rootless"
SINGLE_PID1_DEFERRED_IMAGES = frozenset({"docker-29-8-1-conformance-rootless", DEBIAN_11_CONFORMANCE})
SINGLE_PID1_CHECK = "32 MiB single-PID1 OOM reporting"
SINGLE_PID1_DEFERRAL = "Deferred for DockerLens 0.2.0 (https://github.com/Strukturpiloten/docker-lens/issues/312)"

if TYPE_CHECKING:
    from scripts.runtime_tests import RuntimeContext


def _user(ctx: RuntimeContext, container: str, name: str, *args: str, timeout: int | None = None) -> str:
    return ctx.podman(
        name,
        "exec",
        "--user",
        "1000:1000",
        container,
        "env",
        "HOME=/home/docker",
        "XDG_RUNTIME_DIR=/run/user/1000",
        "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus",
        *args,
        timeout=timeout,
    )


def _probe_user(ctx: RuntimeContext, container: str, name: str, *args: str) -> str:
    if getattr(ctx, "name", None) not in SYSTEMD_CONFORMANCE_IMAGES:
        return _user(ctx, container, name, *args)
    checkpoint_conformance_store(ctx)
    output = _user(ctx, container, name, *args)
    checkpoint_conformance_store(ctx)
    return output


def verify_systemd(ctx: RuntimeContext, container: str) -> None:
    """Require actual system and user managers and delegated memory/PIDs."""
    ctx.assert_equal("guest PID1", ctx.exec("read guest PID1", container, "cat", "/proc/1/comm"), "systemd")
    ctx.exec("active guest user manager", container, "systemctl", "is-active", "user@1000.service")
    _user(ctx, container, "active Docker user service", "systemctl", "--user", "is-active", "docker.service")
    # Check the system manager's delegation boundary for the whole user manager.
    predicate = r"""
unavailable() {
    echo 'service-cgroup=unavailable' >&2
    exit 1
}
path=$(systemctl show user@1000.service --property=ControlGroup --value 2>/dev/null) || unavailable
case "$path" in
    *//*|*/./*|*/../*|*[![:graph:]]*) unavailable ;;
    /user@1000.service|/*/user@1000.service) ;;
    *) unavailable ;;
esac
controllers=$(cat "/sys/fs/cgroup$path/cgroup.controllers" 2>/dev/null) || unavailable
memory=absent
pids=absent
set -f
for control in $controllers; do
    case "$control" in
        memory) memory=present ;;
        pids) pids=present ;;
    esac
done
if [ "$memory:$pids" != present:present ]; then
    printf 'service-cgroup=available memory=%s pids=%s\n' "$memory" "$pids" >&2
    exit 1
fi
"""
    args = ()
    if ctx.name == "docker-29-8-1-conformance-rootless" and ctx.architecture == "amd64":
        # Use the predicate's existing guest exec and artifact record. The
        # snapshot has its own short deadline, so failure falls through.
        snapshot = r"""
export LC_ALL=C
as_docker_user() {
    setpriv --reuid=1000 --regid=1000 --clear-groups env HOME=/home/docker \
        XDG_RUNTIME_DIR=/run/user/1000 DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus "$@"
}

read_unit() {
    local unit=$1 fields=$2 properties property value
    shift 2
    properties=$("$@" show --all "--property=$fields" "$unit" 2>/dev/null) || properties=
    control_group=
    for property in ${fields//,/ }; do
        if [[ $properties =~ (^|$'\n')$property=([^$'\n']*) ]] && (( ${#BASH_REMATCH[2]} <= 128 )); then
            value=${BASH_REMATCH[2]}
            printf '%s %s=<%s>\n' "$unit" "$property" "$value"
            if [[ $property == ControlGroup ]]; then
                case "$value/" in
                    *//*|*/./*|*/../*|*[![:graph:]]*) ;;
                    /"$unit"/|/*/"$unit"/) control_group=$value ;;
                esac
            fi
        else
            printf '%s %s=unavailable\n' "$unit" "$property"
        fi
    done
}

read_group() {
    local label=$1 path=$2 file raw
    printf '%s path=%s\n' "$label" "${path:-unavailable}"
    for file in cgroup.controllers cgroup.subtree_control; do
        if [[ -z $path ]]; then
            printf '%s=unavailable\n' "$file"
        elif raw=$(head -c 97 -- "/sys/fs/cgroup${path%/}/$file" 2>&1 && printf .); then
            # A sentinel preserves trailing newlines through shell substitution.
            raw=${raw%.}
            if (( ${#raw} > 96 )); then
                printf '%s=unavailable (oversize)\n' "$file"
            else
                printf '%s=read bytes=%s <%s>\n' "$file" "${#raw}" "$raw"
            fi
        elif [[ $raw == *': No such file or directory' ]]; then
            printf '%s=missing\n' "$file"
        else
            printf '%s=unreadable\n' "$file"
        fi
    done
}

read_group guest-root /
for slice in user.slice user-1000.slice; do
    read_unit "$slice" ControlGroup systemctl
    read_group "$slice" "$control_group"
done
read_unit user@1000.service ControlGroup,Delegate,DelegateControllers systemctl
manager=$control_group
read_group user@1000.service "$manager"
read_unit docker.service ControlGroup,Delegate,DelegateControllers as_docker_user systemctl --user
docker_unit=$control_group
if [[ -n $manager && $docker_unit == "$manager/"* ]]; then
    # Keep the optional ancestor rows within the existing evidence log limit.
    set --
    parent=${docker_unit%/*}
    while [[ $parent != "$manager" && $# -lt 2 ]]; do
        set -- "$parent" "$@"
        parent=${parent%/*}
    done
    if [[ $parent != "$manager" ]]; then
        printf 'Docker ancestors=unavailable (depth limit)\n'
    fi
    for parent; do
        read_group Docker-ancestor "$parent"
    done
else
    printf 'Docker ancestors=unavailable\n'
fi
read_group docker.service "$docker_unit"

format='CgroupDriver={{.CgroupDriver}} CgroupVersion={{.CgroupVersion}} ServerVersion={{.ServerVersion}}'
format+=' MemoryLimit={{.MemoryLimit}} PidsLimit={{.PidsLimit}}'
if info=$(as_docker_user docker --host=unix:///run/user/1000/docker.sock info --format "$format" 2>/dev/null) \
    && [[ $info == CgroupDriver=[![:space:]]* ]] && (( ${#info} <= 128 )); then
    printf 'Docker daemon %s\n' "$info"
else
    printf 'Docker daemon CgroupDriver=unavailable\n'
fi
"""
        predicate = (
            'timeout --kill-after=1s 5s bash -uc "$1" 2>/dev/null || '
            'printf "delegation snapshot=unavailable exit=%s\\n" "$?"\n'
        ) + predicate
        args = ("--", snapshot)
    ctx.exec("delegated Docker user controllers", container, "sh", "-euc", predicate, *args)
    resources = _user(
        ctx,
        container,
        "Docker delegated limits",
        "docker",
        "info",
        "--format",
        "{{.CgroupDriver}} {{.CgroupVersion}} {{.MemoryLimit}} {{.PidsLimit}}",
    )
    ctx.assert_equal("Docker systemd, cgroup v2, memory and PIDs", resources, "systemd 2 true true")
    ctx.exec(
        "read both guest Docker sockets and their directory owner",
        container,
        "sh",
        "-euc",
        'test "$(stat -c "%u:%g" /dockerlens-native)" = 1000:1000; '
        "test -S /run/user/1000/docker.sock; test -S /dockerlens-native/docker.sock",
    )
    _user(
        ctx,
        container,
        "read Engine through DockerLens socket",
        "docker",
        "--host=unix:///dockerlens-native/docker.sock",
        "version",
        "--format",
        "{{.Server.Version}}",
    )


def _read_memory_counters(output: str, phase: str) -> tuple[str, int, int]:
    row = re.findall(rf"^{phase} (max|[0-9]+) ([0-9]+) ([0-9]+)$", output, re.MULTILINE)
    if len(row) != 1:
        raise ProbeError(f"incomplete workload-local memory counters: {phase}")
    limit, oom, killed = row[0]
    return limit, int(oom), int(killed)


def _verify_memory(ctx: RuntimeContext, container: str, image: str, case: str, limits: tuple[str, ...]) -> None:
    memory_name = f"docker-conformance-memory-{case}"
    single_pid1 = case == "single-pid1"
    since = str(time.time_ns() // 1_000_000_000)
    scoped = getattr(ctx, "name", None) in SYSTEMD_CONFORMANCE_IMAGES
    if scoped:
        checkpoint_conformance_store(ctx)
    try:
        identity = _user(
            ctx,
            container,
            f"start nested memory probe ({case})",
            "docker",
            "run",
            "--detach",
            "--name",
            memory_name,
            *limits,
            "--pids-limit",
            "32",
            "--entrypoint",
            RESOURCE_PROBE,
            image,
            "memory-single-pid1" if single_pid1 else "memory",
        )
        if re.fullmatch(r"[a-f0-9]{64}", identity) is None:
            raise ProbeError("nested memory probe returned no container ID")
        if scoped:
            checkpoint_conformance_store(ctx)
        status = _probe_user(ctx, container, f"wait for memory probe ({case})", "docker", "wait", identity)
        state = json.loads(
            _probe_user(
                ctx,
                container,
                f"read Docker memory probe state ({case})",
                "docker",
                "inspect",
                "--format",
                "{{json .State}}",
                identity,
            )
        )
        output = _probe_user(ctx, container, f"read nested memory counters ({case})", "docker", "logs", identity)
        events = _probe_user(
            ctx,
            container,
            f"query matching Docker OOM events ({case})",
            "docker",
            "events",
            "--since",
            since,
            "--until",
            str(time.time_ns() // 1_000_000_000 + 1),
            "--filter",
            f"container={identity}",
            "--filter",
            "event=oom",
            "--format",
            "{{json .}}",
        )
        oom_events = [json.loads(line) for line in events.splitlines()]
        before = _read_memory_counters(output, "before")
        after = before if single_pid1 else _read_memory_counters(output, "after")
        finite = case in {"finite", "single-pid1"}
        expected_limit = {"single-pid1": "33554432", "finite": "67108864"}.get(case, "max")
        expected_exit = OOM_EXIT_CODE if finite else 0
        if (
            before[0] != expected_limit
            or after[0] != expected_limit
            or status != str(expected_exit)
            or state.get("ExitCode") != expected_exit
            or state.get("OOMKilled") is not finite
        ):
            raise ProbeError(f"nested memory probe state or limit mismatch ({case})")
        if finite:
            if not any(
                event.get("Action") == "oom" and event.get("Actor", {}).get("ID") == identity for event in oom_events
            ):
                raise ProbeError("finite memory probe lacks a matching Docker OOM event")
            if not single_pid1 and (
                "child-sigkill" not in output.splitlines() or after[1] <= before[1] or after[2] <= before[2]
            ):
                raise ProbeError("supervised memory probe lacks local OOM")
        elif before != after or oom_events or "written 100663296" not in output.splitlines():
            raise ProbeError(f"uncapped memory control did not complete without OOM ({case})")
    finally:
        _user(ctx, container, "remove owned memory probe", "docker", "rm", "--force", "--volumes", memory_name)
        _user(
            ctx,
            container,
            "verify memory probe cleanup",
            "sh",
            "-euc",
            'remaining=$(docker ps -aq --filter "name=^/$1$"); test -z "$remaining"',
            "--",
            memory_name,
        )


def verify_enforcement(ctx: RuntimeContext, container: str, image: str) -> None:
    """Verify local memory effects, Docker reporting, bounded PID refusal and cleanup."""
    if ctx.name in SYSTEMD_CONFORMANCE_IMAGES:
        from scripts.runtime_docker_pids import verify_pids  # noqa: PLC0415

        verify_pids(ctx, container, image)
    for case, limits in (
        ("omitted", ()),
        ("zero", ("--memory", "0")),
        ("finite", ("--memory", "64m", "--memory-swap", "64m")),
    ):
        _verify_memory(ctx, container, image, case, limits)
    output = _probe_user(
        ctx,
        container,
        "bounded nested PID enforcement",
        "docker",
        "run",
        "--rm",
        "--pids-limit",
        "16",
        "--memory",
        "64m",
        "--memory-swap",
        "64m",
        "--entrypoint",
        RESOURCE_PROBE,
        image,
        "pids",
    )
    if "bounded-pid-refusal" not in output:
        raise ProbeError("PID probe lacks cgroup event and fork-refusal evidence")
    if ctx.name in SINGLE_PID1_DEFERRED_IMAGES:
        ctx.skip(SINGLE_PID1_CHECK, SINGLE_PID1_DEFERRAL)
    else:
        _verify_memory(ctx, container, image, "single-pid1", ("--memory", "32m", "--memory-swap", "32m"))
