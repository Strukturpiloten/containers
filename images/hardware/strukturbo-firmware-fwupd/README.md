# fwupd firmware provider

The OCI entrypoint accepts `assess`, `apply` or `verify` and reads one JSON
object from standard input. Every result includes `schemaVersion`, `provider`,
`operation` and `status`. Assessment needs only the schema version.

```json
{"schemaVersion":"strukturbo.firmware-provider/v1"}
```

The runner supplies the host fwupd daemon's system bus socket and disables
networking in the container. The provider uses the fwupd 2.1.9 D-Bus interface,
which preserves release lookup errors. It reports metadata failures, device
inhibits and pending activation as assessment failures so a vendor updater
cannot take over fwupd-owned hardware. Results reference applicable cabinets
by SHA-256. The controller and runner supply the approved catalogue mapping.

Assessment reports a PCI alias when fwupd provides it or the subsystem-qualified
identity uniquely matches a sysfs device. Post-activation readback identifies
the device by its unique fwupd DeviceId and retains the approved component
identity even if its PCI address moved.

Apply requires the exact approved step and its current applicable release.
It copies the cabinet from `/payload/firmware` into a sealed RAM file and checks
the approved digest. It passes the same sealed file to the daemon for cabinet
inspection and install. The archive must name one firmware component and one
release, and the daemon must identify one compatible device with no composite
or multi-release queue. The runner grants one invocation after recording its
intent. An uncertain invocation requires running-version readback and
controller recovery. A successful install acknowledges the request.
Verification reads the running target version after activation.

Device eligibility comes from fwupd and includes UEFI capsules where qualified.
Capsules require a working firmware ESRT and a qualified EFI System Partition
path configured for the host daemon. This image supplies no daemon service,
automatic reboot or partition mounting. Disposable runtime checks use the
fwupd test plugin. Physical devices and activation mechanisms require separate
qualification.
