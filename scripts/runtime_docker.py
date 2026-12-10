"""Native, bounded Docker daemon checks using the isolated outer Podman context."""

# The synthetic resource names and shell commands are intentionally explicit in evidence.
# ruff: noqa: EM101, EM102, PLR0915, S108, TRY003

from __future__ import annotations

import json
import socket
import time
from typing import TYPE_CHECKING, Any

from scripts.runtime_docker_conformance import _user as conformance_user_exec
from scripts.runtime_docker_conformance import verify_enforcement, verify_systemd
from scripts.runtime_resource_budgets import (
    MEMORY_LIMIT_BYTES,
    IsolatedStoreDiskBudget,
    outer_container_limits,
    verify_outer_container_limits,
)
from scripts.runtime_tests import ProbeError

MAX_HTTP_RESPONSE = 8192
_HTTP_RESPONDER = r"""#!/bin/sh
# Read the request headers before replying so closing the socket can send a FIN.
cr=$(printf '\r')
while IFS= read -r line; do
    case "$line" in
        ''|"$cr")
            printf 'HTTP/1.0 200 OK\r\nContent-Length: 17\r\n\r\ndocker-native-ok\n'
            exit
            ;;
    esac
done
"""


if TYPE_CHECKING:
    from pathlib import Path

    from scripts.runtime_tests import RuntimeContext


def _wait_http(port: int, marker: bytes, *, timeout: int = 20) -> None:
    deadline = time.monotonic() + timeout
    last_result = "no connection"
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=2) as connection:
                connection.sendall(b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n")
                response = bytearray()
                while len(response) < MAX_HTTP_RESPONSE:
                    try:
                        chunk = connection.recv(MAX_HTTP_RESPONSE - len(response))
                    except TimeoutError:
                        break
                    if not chunk:
                        break
                    response.extend(chunk)
                    if marker in response:
                        return
            last_result = repr(response[:200])
        except OSError as error:
            last_result = str(error)
        time.sleep(0.5)
    raise ProbeError(f"published nested Docker port {port} did not serve the synthetic marker: {last_result}")


def run_docker(
    ctx: RuntimeContext,
    profile: dict[str, Any],
    *,
    archive: Path,  # noqa: ARG001 - interface shared with other runtime probes
    allow_privileged: bool,
    skip_nested: bool,
) -> None:
    """Exercise CLI, daemon API, storage, network, mounts, ports, and owned cleanup."""
    mode = profile["mode"]
    expected_uid = "1000" if mode == "rootless" else "0"
    cli = ctx.podman(
        "Docker CLI, identity and payload provenance",
        "run",
        "--rm",
        "--security-opt",
        "label=disable",
        *outer_container_limits(),
        *(["--user", "1000:1000"] if profile.get("launcher") == "systemd" else []),
        ctx.image_ref,
        "sh",
        "-euc",
        'test "$(id -u)" = "$1"; '
        "provenance=/usr/share/strukturpiloten/docker; "
        'test -s "$provenance/engine-version"; '
        'if test -s "$provenance/engine-archive-sha256"; then :; '
        'else test "$(cat "$provenance/provenance-kind")" = distro-package; '
        "for item in package-version vendor-source os-packages docker-version dockerd-version; do "
        'test -s "$provenance/$item"; done; '
        'test "$(docker --version)" = "$(cat "$provenance/docker-version")"; '
        'test "$(dockerd --version)" = "$(cat "$provenance/dockerd-version")"; '
        "fi; docker --version; dockerd --version",
        "--",
        expected_uid,
    )
    if "Docker version" not in cli:
        raise ProbeError("Docker CLI did not report its version")
    if mode == "rootless" and ctx.name.startswith("docker-opensuse-"):
        ctx.podman(
            "rootless UID mapping helpers use setuid only",
            "run",
            "--rm",
            "--security-opt",
            "label=disable",
            *outer_container_limits(),
            ctx.image_ref,
            "sh",
            "-euc",
            """test "$(cat /usr/share/strukturpiloten/docker/uidmap-helper-mode)" = setuid-only;
for helper in /usr/bin/newuidmap /usr/bin/newgidmap; do
    test "$(stat -c '%u:%g %a' "$helper")" = '0:0 4755';
    helper_caps="$(getcap "$helper")";
    test -z "$helper_caps";
done;
echo setuid-only""",
        )
    if skip_nested or profile.get("nestedRuntime", True) is False:
        ctx.skip("nested Docker runtime", "disabled by CLI" if skip_nested else "disabled in metadata")
        return
    if profile["outerPrivilege"] == "privileged" and not allow_privileged:
        ctx.skip("nested Docker runtime", "privileged test requires trusted context")
        return

    with IsolatedStoreDiskBudget(ctx) as budget:
        _run_nested_docker(ctx, profile, expected_uid, budget)


def _run_nested_docker(  # noqa: C901, PLR0912 - shared lifecycle retains one cleanup scope
    ctx: RuntimeContext, profile: dict[str, Any], expected_uid: str, budget: IsolatedStoreDiskBudget
) -> None:
    mode = profile["mode"]
    systemd = profile.get("launcher") == "systemd"
    debian_systemd = ctx.name == "docker-debian-11-conformance-rootless"
    # Bullseye runc cannot remount the guest /tmp tmpfs read-only without
    # preserving its locked mount flags. Use the existing UID 1000-owned
    # directory on the guest root filesystem for this run's bind source.
    bind_source = "/dockerlens-native/docker-native-bind" if debian_systemd else "/tmp/docker-native-bind"
    # A Docker archive of the exact built image is a version-pinned, offline fixture.
    # The inner daemon receives no host Docker socket and the outer launcher stays Podman.
    fixture = ctx.directory / "docker-native-fixture.tar"
    budget.checkpoint()
    ctx.podman(
        "save synthetic Docker fixture",
        "save",
        "--format",
        "docker-archive",
        "--output",
        str(fixture),
        ctx.image_ref,
        timeout=180,
    )
    budget.checkpoint()
    outer_args = [
        *outer_container_limits(),
        "--device",
        "/dev/fuse",
        "--volume",
        f"{fixture}:/tmp/docker-native-fixture.tar:ro",
        "--publish",
        "127.0.0.1::18080",
    ]
    if ctx.name in {"docker-debian-11-rootless", "docker-debian-11-conformance-rootless"}:
        # Native Bullseye Docker 20.10.5 predates the OOM-score fix in Moby #46626.
        # With an inherited positive score, its runc cannot lower a nested container
        # to Docker's default score of zero (Moby #46563). Normalize the privileged
        # outer workload while keeping every inner docker run at its default.
        outer_args.extend(["--oom-score-adj", "0"])
    if profile["outerPrivilege"] == "privileged":
        outer_args.append("--privileged")
    else:
        outer_args.extend(["--security-opt", "apparmor=unconfined"])
    if systemd:
        outer_args.extend(
            ["--systemd=always", "--memory-swap", str(MEMORY_LIMIT_BYTES), "--tmpfs", "/run", "--tmpfs", "/tmp"]
        )
    budget.checkpoint()
    container = ctx.start("start nested Docker daemon", options=tuple(outer_args))

    def exec_checked(name: str, *args: str) -> str:
        budget.checkpoint()
        output = conformance_user_exec(ctx, container, name, *args) if systemd else ctx.exec(name, container, *args)
        budget.checkpoint()
        return output

    def docker(name: str, *args: str) -> str:
        return exec_checked(name, "docker", *args)

    try:
        budget.checkpoint()
        verify_outer_container_limits(ctx, container)
        if ctx.name in {"docker-debian-11-rootless", "docker-debian-11-conformance-rootless"}:
            score = exec_checked("read legacy Docker outer OOM score", "cat", "/proc/1/oom_score_adj")
            ctx.assert_equal("legacy Docker outer OOM score", score, "0")
        budget.checkpoint()
        exec_checked(
            "wait for Docker daemon API",
            "sh",
            "-euc",
            "for n in $(seq 1 45); do docker info >/dev/null 2>&1 && exit 0; sleep 1; done; exit 1",
        )
        if systemd:
            verify_systemd(ctx, container)
        uid = exec_checked("inspect inner daemon user", "id", "-u")
        ctx.assert_equal("inner daemon user", uid, expected_uid)
        version_text = docker("read Docker API versions", "version", "--format", "{{json .Server}}")
        version = json.loads(version_text)
        engine_version = exec_checked(
            "read verified Engine version",
            "cat",
            "/usr/share/strukturpiloten/docker/engine-version",
        )
        ctx.assert_equal("daemon Engine version", version["Version"], engine_version)
        if not version.get("ApiVersion") or not version.get("MinAPIVersion"):
            raise ProbeError("daemon did not report API version range")
        info_text = docker("inspect Docker storage and security", "info", "--format", "{{json .}}")
        info = json.loads(info_text)
        if not info.get("Driver"):
            raise ProbeError("daemon did not initialize a storage driver")
        security = [str(value) for value in info.get("SecurityOptions", [])]
        rootless = any("rootless" in value for value in security)
        ctx.assert_equal("daemon rootless security", str(rootless).lower(), str(mode == "rootless").lower())

        docker("load synthetic nested image", "load", "--input", "/tmp/docker-native-fixture.tar")
        if systemd:
            verify_enforcement(ctx, container, ctx.image_ref)
        nested = ctx.image_ref
        docker("create isolated Docker network", "network", "create", "docker-native-probe")
        docker("create isolated Docker volume", "volume", "create", "docker-native-probe")
        try:
            exec_checked(
                "create synthetic bind source",
                "sh",
                "-euc",
                'mkdir -p -- "$1"; echo bind-ok > "$1/marker"',
                "--",
                bind_source,
            )
            docker(
                "write named volume in nested container",
                "run",
                "--rm",
                "--user",
                "0",
                "--mount",
                "type=volume,source=docker-native-probe,target=/probe",
                nested,
                "sh",
                "-euc",
                "echo volume-ok > /probe/marker",
            )
            mount_probe = "cat /volume/marker; cat /bind/marker"
            if debian_systemd:
                # Check both access modes in the container that read the markers.
                mount_probe += (
                    "; touch /volume/write-test; rm /volume/write-test; "
                    "if error=$(LC_ALL=C sh -c 'echo write-test > /bind/write-test' 2>&1); then exit 1; fi; "
                    "printf '%s\n' \"$error\" >&2; "
                    "case \"$error\" in *'Read-only file system'*) ;; *) exit 1 ;; esac; "
                    "test ! -e /bind/write-test"
                )
            marker = docker(
                "read bind and named volume mounts",
                "run",
                "--rm",
                "--mount",
                "type=volume,source=docker-native-probe,target=/volume",
                "--mount",
                f"type=bind,source={bind_source},target=/bind,readonly",
                nested,
                "sh",
                "-euc",
                mount_probe,
            )
            ctx.assert_equal("nested mount content", marker, "volume-ok\nbind-ok")
            docker(
                "start healthy published-port container",
                "run",
                "--detach",
                "--name",
                "docker-native-web",
                "--network",
                "docker-native-probe",
                "--publish",
                "18080:8080",
                "--restart",
                "unless-stopped",
                "--health-cmd",
                "busybox wget -q -O /dev/null http://127.0.0.1:8080/",
                "--health-interval",
                "2s",
                "--health-retries",
                "3",
                nested,
                "sh",
                "-euc",
                f"cat > /tmp/serve-http <<'EOF'\n{_HTTP_RESPONDER}EOF\n"
                "chmod 0755 /tmp/serve-http; "
                "if busybox nc --help 2>&1 | grep -q -- '-lk'; then "
                "exec busybox nc -lk -p 8080 -e /tmp/serve-http; "
                "else exec busybox nc -ll -p 8080 -e /tmp/serve-http; fi",
            )
            exec_checked(
                "wait for synthetic HTTP container",
                "sh",
                "-euc",
                "for n in $(seq 1 15); do "
                'test "$(docker inspect --format "{{.State.Health.Status}}" docker-native-web)" = healthy && exit 0; '
                "sleep 1; done; docker logs docker-native-web; exit 1",
            )
            settings = docker(
                "read health and restart settings",
                "inspect",
                "--format",
                "{{.HostConfig.RestartPolicy.Name}} {{.Config.Healthcheck.Test}}",
                "docker-native-web",
            )
            if "unless-stopped" not in settings or "wget" not in settings:
                raise ProbeError(f"nested health/restart settings were not retained: {settings}")
            docker(
                "verify synthetic Docker network DNS",
                "run",
                "--rm",
                "--network",
                "docker-native-probe",
                nested,
                "sh",
                "-euc",
                "busybox wget -q -O - http://docker-native-web:8080/ | grep -F docker-native-ok",
            )
            budget.checkpoint()
            outer_port = ctx.port(container, 18080)
            budget.checkpoint()
            _wait_http(outer_port, b"docker-native-ok")
            budget.checkpoint()
            ctx.checks.append({"name": "host published port", "status": "passed", "port": outer_port})
        finally:
            ctx.exec(
                "remove owned nested Docker resources",
                container,
                "sh",
                "-euc",
                "docker rm -f docker-native-web >/dev/null 2>&1 || true; "
                "docker network rm docker-native-probe >/dev/null 2>&1 || true; "
                "docker volume rm -f docker-native-probe >/dev/null 2>&1 || true; "
                'rm -rf -- "$1"',
                "--",
                bind_source,
            )
            cleanup_readback = (
                'test -z "$(docker ps -aq --filter name=docker-native-web)"; '
                "! docker network inspect docker-native-probe >/dev/null 2>&1; "
                "! docker volume inspect docker-native-probe >/dev/null 2>&1"
            )
            cleanup_source = ()
            if debian_systemd:
                # Require successful queries before accepting absence of owned
                # resources. A disconnected daemon cannot prove cleanup.
                cleanup_readback = (
                    "containers=$(docker ps -aq --filter name=docker-native-web); "
                    "networks=$(docker network ls -q --filter name=docker-native-probe); "
                    "volumes=$(docker volume ls -q --filter name=docker-native-probe); "
                    'test -z "$containers$networks$volumes"; test ! -e "$1"'
                )
                cleanup_source = ("--", bind_source)
            ctx.exec(
                "verify nested Docker cleanup readback", container, "sh", "-euc", cleanup_readback, *cleanup_source
            )
    finally:
        try:
            ctx.logs(container)
        finally:
            ctx.podman(
                "signal owned Docker daemon PID 1",
                "exec",
                container,
                "sh",
                "-c",
                "systemctl poweroff" if systemd else "kill -TERM 1",
                check=False,
            )
            ctx.podman("wait for owned Docker daemon exit", "wait", container, timeout=30)
