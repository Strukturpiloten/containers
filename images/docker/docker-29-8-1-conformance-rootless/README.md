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

The root-owned mode-0644 `/etc/systemd/user.conf.d/90-dockerlens-pids-leaf.conf`
sets `[Manager] DefaultTasksMax=infinity`. This default applies to **every user
unit without its own task limit**, including Docker's transient container scopes;
the daemon service's own `TasksMax` alone does not set that default. Explicit
container limits remain separate. The stock UID slice policy and finite outer
512-PID cap remain in place; an unlimited local leaf does not imply unlimited
aggregate headroom. The compatible correction retains the maintained `v29.8.1`
image contract and historical Engine/CLI payload, with a new immutable build identity.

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

On each declared native architecture, producer CI additionally holds a childless
PID probe and joins its Engine ID/PID to the transient user scope and actual leaf.
It reads the live manager default, scope `TasksMax`, local `pids.max` and ancestor
caps separately. Missing, unreadable or malformed intermediate ancestor caps fail
the check. The hierarchy root is recorded explicitly when it has no `pids.max`;
if a cap is visible there, its value must be read successfully and validated too.
Omitted and explicit `-1` requests require literal leaf `max`;
on this pinned guest, `docker inspect` reports `PidsLimit=null` for both an
omitted flag and explicit `--pids-limit -1`. Each case still uses its own request
argv and independent leaf/enforcement checks; configured zero is not accepted
as either readback. Finite 16/64 requests must retain exact integer configured
values and require literal leaf 16/64. The 16 control acquires exactly 15
children, observes EAGAIN with increasing leaf-local events, reaps and reuses a
slot. The 64 and both uncapped controls acquire 32 children without refusal.
Every case retains a 12-second worker alarm, sequential execution, separate
64 MiB container memory limit and verified owned-container cleanup.
This producer CLI coverage does not replace DockerLens's six-role CLI/rendered
consumer acceptance or full-workload headroom qualification on the stock UID policy.

DockerLens tests the published digest with both
CLI and product-rendered requests for omitted, zero and 64 MiB limits. In those
tests, PID 1 waits for the child that allocates memory and returns its exit status.
