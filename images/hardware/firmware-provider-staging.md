# Firmware provider staging

Use the existing **Publish images** workflow with scope `image` and an exact target. This is a staging path for reviewed source on `staging/firmware-providers-v0.1`. The two providers retain `experimental` and `isolated-test` metadata and are excluded from scheduled builds. Keep this staging branch outside the main merge queue. The source branch contains genuinely shared runtime-test changes, so a main merge would select the wider image fleet.

After separate approval to publish and a green **Required CI** on the exact branch head, confirm that the branch still identifies the reviewed source. Review the generated plan before each dispatch. The two allowed targets are `nvidia-networking` and `strukturbo-firmware-fwupd`. Invoke once per approved image.

```sh
git ls-remote origin refs/heads/staging/firmware-providers-v0.1
gh workflow run publish-images.yml --ref staging/firmware-providers-v0.1 \
  -f scope=image -f target=nvidia-networking
gh workflow run publish-images.yml --ref staging/firmware-providers-v0.1 \
  -f scope=image -f target=strukturbo-firmware-fwupd
```

Each dispatch selects one AMD64 image, runs the normal OCI, runtime and scan gates, and uses the standard signing and attestation steps. It publishes a canonical run tag and the branch tag `staging-firmware-providers-v0.1`. Existing main, latest and SemVer tags remain unchanged. A staging run has no default-branch GitHub Release finalization.

The standard first-publication scan requires authenticated evidence that the registry package is absent. The baseline remains `latest`. Once a staging-only package exists without that baseline, further staging dispatches require a separate reviewed baseline policy. Preserve any canonical image and publication evidence from a partial run for review before retrying.

For each completed approved run, record the exact source revision and workflow run and attempt. Verify the image index, AMD64 manifest, associated runtime and scan evidence, signature and build provenance before recording the exact `ghcr.io/strukturpiloten/<image>@sha256:<index-digest>` in the separately reviewed Device delivery configuration. Registered hosts consume that digest through the existing registry staging and Device authorization flow. Test the exact digest with a registered disposable Device and confirm that an unregistered Device receives no provider offer. The staging tags are for lookup. Keep the licensed NVIDIA executable and firmware in their separately controlled local custody. Physical writes and activation require their own device qualification and approval.
