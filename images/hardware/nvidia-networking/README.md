# NVIDIA Networking firmware provider

This x86-64 provider implements `strukturbo.firmware-provider/v1` as a single stdin JSON request and stdout JSON result. Run with `assess`, `apply` or `verify`. The maintenance runner owns authorization, digest-pinned OCI selection, write intent, activation and recovery.

The public OCI image contains neither the vendor executable nor firmware. Obtain the Linux amd64 MFT 4.22.1-417 LTS archive directly from NVIDIA under the supplied license, and extract the `mft_4.22.1-417_amd64.deb` data privately. Mount only its unmodified `usr/bin/flint_ext` read-only at `/vendor/flint_ext`. The provider checks both the executable SHA-256 and reported version. With a read-only container root, mount a small private tmpfs at `/var/log/mft` for Flint, which creates its log directory even for image-only commands. The MFT EULA's redistribution clause covers integration with products incorporating Mellanox hardware. It does not grant a general right to publish this binary in a standalone provider image. Keep the vendor archive, package and extracted tool under local custody. [MFT download page](https://network.nvidia.com/support/firmware/mlxup-mft/) · [MFT EULA](https://network.nvidia.com/pdf/MFT/Mellanox_MFT_EULA.pdf)

## Runtime inputs

- With no catalog mounts, assessment inventories NVIDIA PCI hardware and leaves executable updates empty. Its request is `{"schemaVersion":"strukturbo.firmware-provider/v1"}`.
- For image assessment or apply, mount the runner's verified catalog and its raw detached Ed25519 signature read-only at `/catalog/catalog.json` and `/catalog/catalog.sig`. The independently approved raw catalog SHA-256 and Ed25519 PEM public key belong at `/trust/catalog.sha256` and `/trust/catalog.pem`. The digest file is lowercase hexadecimal with an optional final newline. Supply a single read-only candidate at `/payload/firmware`. The provider verifies the catalog, file digest and Flint image identity locally. It does not fetch anything.
- An approved component carries `id`, `serial`, `model`, `subsystem`, `psid` and `matchKeys`. The assessment row's `diagnostics` string contains compact JSON with PCI ID, VPD board revision and each port's personality when available. A matching read-only candidate also appears there. An unsupported or failed row can omit unavailable identity fields and always has zero updates. PCI aliases help deduplicate an assessment. The stable ID uses VPD serial and full board identity independently of the PCI address. Linux mlx4 RDMA sysfs provides the running version. Missing or ambiguous device identity fails closed.
- The apply request adds `previousVersion`, `targetVersion`, `payload` with `kind`, `sha256` and `reference`, `activation`, and `requires`. Apply re-enumerates the approved component, rechecks the signed qualification and running predecessor, verifies the immutable firmware bytes and reads the adapter flash version before invoking Flint. It passes no forced, cross-flash, GUID, personality or ROM override. A vendor exit with an uncertain write state returns `unknown`. The runner must reconcile rather than replay.
- Verify re-enumerates the same stable identity after activation. Usable `verified` and `not-at-target` replies carry the observed `runningVersion` and exact approved `component`, preserving its assessment aliases even when PCI moves. If the identity is unavailable or ambiguous, the reply omits the component. Stored flash versions and `write-accepted` do not count as running firmware. The provider neither resets nor reboots hardware.

Run the read-only image check on an isolated host with caller-selected local files.

```sh
podman build -f images/hardware/nvidia-networking/Containerfile \
  -t localhost/nvidia-networking:qualification .
jq -nc --arg digest "$APPROVED_IMAGE_SHA256" \
  '{schemaVersion:"strukturbo.firmware-provider/v1",sha256:$digest}' |
  podman run --rm -i --read-only --network none --cap-drop all \
    --security-opt no-new-privileges \
    --tmpfs /var/log/mft:rw,nosuid,nodev,noexec,size=8m \
    --mount "type=bind,src=$FLINT,dst=/vendor/flint_ext,ro" \
    --mount "type=bind,src=$IMAGE,dst=/payload/firmware,ro" \
    localhost/nvidia-networking:qualification inspect-image
```

The offline operation takes no hardware devices and invokes only image query and verification. The runner must independently qualify any required PCI access for a physical operation before enabling it.

## Legacy ConnectX-3 EN evidence

NVIDIA's versioned MFT device access table lists PCI support for ConnectX-3 EN. Its recommended firmware table does not establish a specific ConnectX-3 predecessor-to-target pair. The MFT 4.22.1-417 manual says newly written firmware on ConnectX-3 requires a driver restart. Its `mlxfwreset` documentation limits that utility to Group II devices. NVIDIA's general update instructions use a system reboot and running-version readback. The exact direct transition and the activation method on the target kernel and platform still require qualification. A write proposal requires both independently verified transition and activation evidence. A signed catalog entry with only image evidence returns a matching candidate and no executable update. Firmware versions are compared numerically. An equal version is already current, a newer installed version is never downgraded, and an older version requires its own signed direct transition qualification. [Versioned device access matrix](https://docs.nvidia.com/networking/display/mftv4221417lts/Access%2Bto%2BHardware%2BDevices) · [General firmware update instructions](https://network.nvidia.com/support/firmware/update-instructions/) · [MFT 4.22.1-417 manual](https://docs.nvidia.com/networking/display/nvidia-firmware-tools-mft-documentation-v4-22-1-417-lts.1-417%20LTS.pdf)

The unit suite simulates accepted apply, ambiguous write, incompatible adapter or image, already-current and post-restart verification. A separate real offline image test used Flint with no PCI devices. The tests do not qualify a physical flash.
