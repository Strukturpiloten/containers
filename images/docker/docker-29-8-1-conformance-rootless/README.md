# Docker 29.8.1 rootless conformance fixture

This isolated compatibility fixture retains upstream Engine/CLI **29.8.1**, API
**1.56**, and the historical static archive checksums for both AMD64 and ARM64.
The payload records the original component source revisions; the maintained
`docker-29-rootless` image continues to follow its current Engine release.
Historical bundled components do not gain security fixes from the Debian base.

The outer container boots systemd as root. The inner daemon runs as `dockertest`
(UID/GID 1000, home `/home/docker`) in the ordinary systemd user service
`docker.service`. The image's default command starts guest systemd, which starts
`user@1000.service` and enables the Docker user unit at its default target.
The user manager delegates memory and PIDs; the baked daemon service delegates
its subtree and has `TasksMax=infinity`. The normal finite outer 512-PID,
4-GiB, two-CPU budget still bounds the complete fixture.

Use a trusted privileged cgroup-v2 runner with a private cgroup namespace,
writable delegation and `/dev/fuse`. Producer CI uses rootful Podman with
`--systemd=always`. DockerLens uses rootful Docker on hosted runners and
rootful Podman locally, with systemd enabled for the Podman route.
The daemon uses the systemd cgroup driver,
RootlessKit/slirp4netns and its normal automatically selected rootless storage.
The data root remains `/home/docker/.local/share/docker`, separately mounted by
the consumer. The existing launcher also keeps `/run/user/1000/docker.sock`;
the user unit adds the consumer socket `/dockerlens-native/docker.sock`.
The latter directory must remain writable by UID 1000 when mounted by a caller.
Neither socket exposes a host Docker daemon.

Publication requires the normal producer build, provenance, smoke and scan
jobs on both architectures, including the supervised memory controls and PID
probe. Producer evidence marks the 32 MiB single-PID1 check as skipped for
DockerLens 0.2.0. [DockerLens #312](https://github.com/Strukturpiloten/docker-lens/issues/312)

DockerLens tests the published digest with both
CLI and product-rendered requests for omitted, zero and 64 MiB limits. In those
tests, PID 1 waits for the child that allocates memory and returns its exit status.
