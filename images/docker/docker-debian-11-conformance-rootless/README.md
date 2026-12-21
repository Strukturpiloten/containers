# Debian 11 DockerLens conformance fixture

This isolated compatibility image preserves Debian's signed archived
`docker.io=20.10.5+dfsg1-1+deb11u2`, Engine `20.10.5+dfsg1`, API 1.41 and VFS.
The metadata owns the fixed package revision; package changes need manual review.
The pinned Debian base follows the existing coordinated Debian 11 Renovate group.
Debian 11 is past LTS.

Guest systemd starts the actual UID 1000 `dockertest` user manager and Docker
user service, with delegated CPU, memory and PID controllers. The Debian service
drop-in requires the session bus and sets `TasksMax=168`, providing finite startup
headroom. The daemon configuration explicitly selects the systemd cgroup driver
and VFS. The outer container requires privileged rootful execution, a private
cgroup v2 namespace, controller delegation and `oom_score_adj=0` for this vintage.
The [runner routes](../conformance/README.md) describe producer and consumer
execution and qualification.

The fixture packages a root-owned `0644` drop-in in `/etc/systemd/user.conf.d/`
with `DefaultTasksMax=infinity`. It applies to units in the dedicated guest user
manager that lack an explicit `TasksMax`. The Docker service keeps its 168-task
limit and the delegated manager unit keeps `TasksMax=infinity`. Under the
512-task outer limit, the stock UID slice's 33% policy resolves to 168 tasks.

On each native producer architecture, the shared held PIDs probe joins the
nested Engine container and worker to the guest's transient systemd scope. It
requires literal local `pids.max` values of `max` for both an omitted CLI option
and explicit `--pids-limit -1`, and `16` and `64` for finite CLI requests. The
Bullseye CLI sends zero for the omitted option. The Engine reports null on
Inspect for both unlimited controls. The probe checks leaf-local fork refusal
and events at 16, bounded allocation in the other cases, and reuse and cleanup
for every case. The worker's cgroup v2 mount must expose `pids.events.local`
with enforcing-leaf semantics, which requires the absence of `pids_localevents`.
A `max` leaf still inherits ancestor ceilings. These are isolated image smoke checks.
DockerLens qualification requires the full CLI and rendered-request suite on
the published digest.

The packaged stage verifies installed state, package revision, executable paths,
Engine/CLI versions, UID/GID, home ownership and subordinate IDs. Verification
runs again after installing guest systemd and in the disposable compiler stage.
Compiler packages stay outside the final image. Provenance is recorded beneath
`/usr/share/strukturpiloten/docker/`.

The retained private TasksMax=168 prototype passed independent CLI and rendered
requests for omitted, 64 MiB and explicit-zero memory. The finite cases observed
`memory.max=67108864`, a cgroup OOM kill, an Engine OOM event, exit 137 and
`OOMKilled=true`; omitted and zero controls completed a 96 MiB write. Those
measurements qualify that prototype only. The producer's earlier run 41631173288
failed its original single-PID1 allocator contract with false/137 and incomplete
Engine OOM history. Producer evidence marks that 32 MiB check as skipped for
DockerLens 0.2.0. The bounded supervisor remains required for workload-local
counter readback. [DockerLens #312](https://github.com/Strukturpiloten/docker-lens/issues/312)

DockerLens tests the published digest with both CLI and product-rendered requests
for omitted, zero and 64 MiB limits. In those tests, PID 1 waits for the child
that allocates memory and returns the child's exit status.

Publication requires the normal exact-candidate producer checks and native AMD64
and ARM64 evidence, including cleanup and scans. The 32 MiB deferral lifts the
fixture's Actions hold so those checks can run.
