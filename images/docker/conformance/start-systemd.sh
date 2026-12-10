#!/bin/sh
set -eu
test "$(id -u)" = 0
test "$(cat /usr/share/strukturpiloten/docker/conformance-mode)" = rootless
test -f /sys/fs/cgroup/cgroup.controllers
mkdir -p /run/docker /run/dbus /run/systemd/journal /run/log/journal /run/lock
chown 1000:1000 /run/docker
exec /sbin/init
