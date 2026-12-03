# DockerLens rootless systemd fixtures

These two isolated test fixtures supply a guest systemd PID1, a UID 1000 user
manager and a delegated Docker user service. They require a privileged outer
container with a private cgroup v2 namespace, writable delegated cgroups, `/dev/fuse`,
and temporary `/run` and `/tmp`. They share the host kernel and are not production
container hosts or a containment boundary for malicious privileged workloads.

| Image | Fixed compatibility input |
| --- | --- |
| `docker-debian-11-conformance-rootless` | Signed archived Debian 11 `docker.io=20.10.5+dfsg1-1+deb11u2`, API 1.41, VFS |
| `docker-29-8-1-conformance-rootless` | Verified upstream static Engine 29.8.1 archives, API 1.56, Debian 13 userland |

The default command is `/usr/local/bin/start-conformance-systemd`, running as
root to start guest systemd. The daemon runs as UID 1000, with
`DOCKER_HOST=unix:///run/user/1000/docker.sock` and an additional listener at
`/dockerlens-native/docker.sock`. The latter directory must remain writable
by UID 1000 when mounted by a caller. The daemon stores data at
`/home/docker/.local/share/docker`, and configuration at
`/etc/strukturpiloten/docker/daemon.json` or the upstream service arguments.
Stop the guest with `systemctl poweroff`
and wait for the owned outer container to exit before removing its volumes.
Debian 11 needs outer `--oom-score-adj=0` because its Engine predates Moby's
rootless OOM-score fix. Its Docker user service has `TasksMax=168`; the upstream
service retains `TasksMax=infinity` within the finite outer task ceiling.

Producer CI uses native AMD64 and ARM64 runners with an isolated rootful Podman
store and `--systemd=always`. DockerLens uses rootful Docker on its hosted native
runner and rootful Podman locally. Qualify both consumer routes with their
private namespaces, delegated cgroups, caller-owned socket and data mounts,
finite limits and cleanup.

The producer harness bounds outer CPU, memory and PIDs and verifies cleanup.
It checks systemd, the Docker cgroup driver and PID exhaustion with cgroup
event readback. For DockerLens 0.2.0, producer runtime evidence records the
32 MiB single-PID1 OOM reporting check as skipped for these two fixtures.
The original allocator and its strict matching Docker OOM event,
`OOMKilled=true`, exit 137 and cleanup assertions remain available for
restoration. [DockerLens #312](https://github.com/Strukturpiloten/docker-lens/issues/312)

A bounded memory supervisor measures the mandatory omitted, zero and 64 MiB
cases. It requires local cgroup
OOM counters, a matching Engine event, `OOMKilled=true` and exit 137 in the
finite case. Both uncapped controls must complete a 96 MiB write. The runtime
also checks storage, networking and mounts. An image build or
historical private test alone does not establish a successful publication or
consumer qualification. Per-architecture workflow evidence and immutable registry
readback are required. The historical witness/admission stack in open PRs is not
part of this fixture contract.

Bases retain the repository's existing Renovate digest extraction. Engine archive
checksums and the Debian package version are fixed compatibility inputs: changing
them requires explicit review and a new fixture contract rather than following the
moving Docker 29 release line. Compiler and OS package provenance is retained in
`/usr/share/strukturpiloten/docker`; compiler packages stay in a disposable stage.

DockerLens must separately qualify the published digest through its normal startup,
independent CLI and rendered checks, PIDs and finite/zero/omitted memory cases,
owned cleanup and both outer backends. Producer smoke evidence cannot substitute
for the ordered final consumer release gate.
