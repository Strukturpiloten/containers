# fwupd firmware provider

The OCI entrypoint accepts `assess`, `apply` or `verify` and reads one JSON
object from standard input. Every result includes `schemaVersion`, `provider`,
`operation` and `status`. Assessment needs only the schema version.

```json
{"schemaVersion":"strukturbo.firmware-provider/v1"}
```

The runner supplies the host fwupd daemon's system bus socket and disables
networking in the container. Assessment uses the daemon's current local metadata
and enumerates every component. Prerequisites and release metadata determine
applicability, including for system firmware using UEFI capsules. A cabinet must
have one unambiguous advertised SHA-256 and a usable HTTPS source. Results
reference the cabinet by digest; the controller and runner supply the approved
catalogue-to-location mapping.

Provider overlap uses a PCI alias only when fwupd identifies the address or its
subsystem-qualified PCI identity uniquely matches a sysfs device.

Apply and verify take the exact ordered plan step's component, previous version,
target version, activation, dependencies and payload descriptor. Apply uses the
read-only cabinet mounted at `/payload/firmware`, checks its digest and supported
device GUID and version, and invokes `fwupdmgr local-install` for the selected
device ID. The runner grants one invocation after a durable controller intent.
An uncertain invocation requires running version readback and controller
recovery. A tool success acknowledges the request; verification requires the
running target version after the required activation.

Capsules need a working firmware ESRT and a qualified EFI System Partition path
supported by the host daemon. This image supplies no daemon service, automatic
reboot or partition mounting. Runtime checks use disposable fixtures. Physical
plugin, capsule and platform qualification is separate.
