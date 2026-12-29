# Workflow configuration and updates

`.github/automation.yml` is the source for native runner labels, Python, uv, Syft,
and actionlint versions. `scripts/workflow_config.py` validates it and supplies
native architecture runners to the build planner. Literal workflow YAML is
rendered from `.github/workflow-templates/*.yml.j2`.

After changing configuration or a template, run:

```sh
uv run --frozen --python 3.14 python -m scripts.container_engine generate-workflow
uv run --frozen --python 3.14 python -m scripts.container_engine generate-workflow --check
```

CI checks every generated workflow, Python regression tests, and workflow syntax
with actionlint and ShellCheck.
`Required CI` remains the branch-protection check. Treat a runner upgrade as an
infrastructure change: both native architecture builds and runtime contracts must
pass before merging. Ubuntu 26.04 labels are listed in GitHub's
[runner inventory](https://github.com/actions/runner-images#available-images).
The actionlint compatibility allowlist covers only those two labels until the
linter's built-in inventory catches up; successful scheduling and builds are
verified by GitHub CI.

## Validate workflow syntax locally

Run the same actionlint and ShellCheck commands used by `ci.yml` and
`publish-images.yml` on Linux AMD64 or ARM64. Choose a temporary or project-local
tools directory.

```sh
tools="$(mktemp -d)"
uv run --frozen --python 3.14 python -m scripts.validate_workflows install "$tools"
uv run --frozen --python 3.14 python -m scripts.validate_workflows check "$tools"
```

`install` verifies the four release archives pinned in
`.github/actions/validate-workflows/tools.lock` and retains the native binaries
and their archives. `--archives /path/to/archives` uses retained release files.
Add `--native-only` with that option to qualify only the native install from
an incomplete offline set. Both hosted callers verify the full set.

`check` re-verifies the native archives against the lock, compares the installed
files with fresh extractions, and runs verified private copies. It supplies the
ShellCheck path explicitly and retains actionlint's Pyflakes discovery for Python
shell steps. Both actionlint archive entries and the hosted caller version must
match `.github/automation.yml`. The ShellCheck ARM64 archive must match the
release set by the ShellCheck AMD64 entry.

Renovate groups the actionlint version in automation settings and both workflows
with its archive bindings and checksums. ShellCheck's two archive updates form
their own group. Each group requires dashboard approval and manual merge.
Approve only complete groups.

Renovate updates canonical tool/runner values and the corresponding literals in
generated workflow YAML in the same dependency update. Its custom template
manager tracks major-only, minor and full action tags with their commit digests,
alongside the native manager's generated-workflow references. Python interpreter
updates share an automatic group with project requirements and the lockfile.
The canonical interpreter uses a full patch version so release maturity can be
checked before a new Python line is adopted.

## Completing Renovate updates automatically

`Complete Renovate updates` reconciles generated files on same-repository PRs
authored by `renovate[bot]`. It runs on PR updates, hourly for recovery, and on
manual dispatch. Dispatch with a PR number to check one branch, or leave it empty
to check all open Renovate PRs.

The workflow checks out only the trusted default branch and installs its locked
dependencies. `scripts.renovate_updates` reads immutable Git objects from a PR;
it never checks out or imports PR code. It previews the PR combined with current
`main`, regenerates the maintenance catalogue and workflows, synchronizes action
pin updates between templates and outputs, and verifies that a Python migration
includes a matching interpreter, project requirement and lockfile. Template changes
must match trusted `main` except for literal action tags and commit hashes.

When generated changes are necessary, one completion commit incorporates that
preview of `main` and the generated files. A remote-head lease prevents replacing
concurrent edits. Queued PRs stay unchanged. A real merge conflict requests
Renovate's own rebase checkbox; merely falling behind `main` does not request a
rebase. Plain historical merges of trusted `main` are accepted only when their
trees match Git's clean merge; custom edits remain protected. Repeated runs with
matching files make no commits.

The existing `RELEASE_AUTOMATION_TOKEN` must have repository Contents, Pull requests
and Workflows write access. Its pushes trigger normal PR CI automatically. The
built-in Actions token would require manual approval for the resulting workflow
runs. `gitIgnoredAuthors` allows Renovate to replace the completion bot's commits
when it updates its own branch; human edits retain Renovate's usual protection.
Mend-hosted post-upgrade commands are not required.

Freshness checks, Required CI, the merge queue and dependency version policies
remain enforced. A successful completion run establishes generated-file
consistency; image builds, runtime tests and admission checks still decide whether
a dependency update can merge.

## CI-tool changes and image-input preflight

Non-major `UV_VERSION` updates can receive focused PR and merge-queue
verification. The planner reads the configuration and every generated workflow
at both Git revisions. Its existing tool-only rule accepts isolated uv or
actionlint version fields. An actionlint upgrade also updates the lock, so it
takes the ordinary build and publication path. A known lock-only change selects
validation only. Executable workflow changes,
stale generated values, runner/Python/Syft changes, template or source changes,
and unavailable history retain ordinary build selection.

Focused verification still runs all repository tests, metadata checks, strict
documentation generation, and workflow freshness/lint checks. It builds and tests
`docker-29-rootless`, `podman-alpine-3.24-rootful`, and `nextcloud-phpfpm` on AMD64
and ARM64, including the usual runtime and vulnerability admission checks. This
selects six architecture jobs and two Docker payload jobs instead of the full
fleet. A tool-only push selects no images for publication. Scheduled and manual
runs retain their full or explicitly requested scope; image and runtime changes
retain affected-image and reverse-dependency coverage.

Before PR and queue matrices start, `scripts.image_inputs` checks the
selected image arguments and private payload base-image arguments. Lookups are
deduplicated by digest, then checked for manifest identity and required Linux
platforms. Empty indexes, missing architectures, and missing digests fail the plan
job before expensive builds start. Transient registry failures have a bounded
retry budget; permanently missing manifests are reported immediately. Unselected
images do not participate in this preflight.

Publication planning runs the same check as an advisory and retains its evidence.
A failed preflight there cannot prevent unrelated images from publishing: every
image still has to pass its own build, runtime, vulnerability, and provenance
gates. This preserves independent publication when an upstream registry removes
one base image. PR and merge-queue preflight failures always block `Required CI`.

The `container-build-plan` artifact includes `image-inputs.json`, including on a
preflight failure. Its failed checks identify the exact reference, architectures,
and metadata/payload consumers. Repair a missing pin by resolving a replacement
for the intended tag, verifying both architectures, and updating all intended
consumers together. Keep the digest pin: a valid tag alone does not establish that
the pinned manifest is usable. Preflight is an availability/platform check, not a
replacement for building, testing, scanning, or provenance verification.

To reproduce a plan's input check locally with `skopeo` installed:

```sh
uv run --frozen --python 3.14 python -m scripts.image_inputs \
  --plan build-plan.json --output image-inputs.json
```

## Automatic dependency merges

The [upstream release monitor](upstream-releases.md) creates assigned issues for
missing Docker/Podman compatibility lines and proposes verified Docker Engine
updates. Renovate continues maintaining existing Podman patch lines and pinned
base-image digests.

Eligible Renovate updates use platform auto-merge, including major, minor,
patch, digest and pin updates. This applies to actions and their templates,
Python packages, PHP extensions, Composer, scanners and other managed tools.
The actionlint and ShellCheck groups require manual merge.
Declared image compatibility lines and allowed version ranges still constrain
which releases Renovate proposes. New Docker/Podman compatibility images are
tracked by the upstream release monitor; auto-merge does not create new images.

For PHP-FPM extension updates, record the manifest and version of the artifact
the pinned installer selects, along with its source revision or archive digest.
Check that the selected artifact declares support for the recipe's PHP version.
Installer 0.14.1 can accept exact numeric pins with an absent or mismatched
manifest and can bypass release and manifest PHP constraints. Extension-level
PHP gates still apply.
Offline resolver fixtures show selection and rejection with projected inputs.
A public Composer archive comparison verifies the referenced ZIP's identity and
contents. To verify what a native job consumed, record the SHA-256 of the
distribution bytes delivered to the installer for the exact build lane and
compare it with the inspected archive's digest. Retain the provider and reference
in a receipt tied to the native attempt and output image archive. A logged
filename, URL, or source reference paired with a separate public digest leaves
the consumed bytes unknown.
Verify installed versions and exercise PHP-FPM on the target architectures to
establish runtime coverage beyond the source metadata check. Renovate owns its
datasource behavior. This repository owns the manager configuration, recipe
version pins, and installer OCI digest pin. The mlocati project owns the
installer's release and resolver behavior.

Python keeps receiving stable patches on its existing line. A new release line
becomes eligible only at patch level 4 or later: 3.15.0 through 3.15.3 are excluded,
whereas 3.15.4 and later stable patches qualify. The same rule applies to future
lines (for example, 3.16.4). Prereleases and floating candidate versions do not
qualify. The `allowedVersions` filter is evaluated against full upstream release
versions; it is not a delay measured in days. The Python group can be recreated
after a premature PR is closed, so a later eligible release is not suppressed.

Python migrations must include the exact interpreter pin, matching project minor
line and lockfile. Renovate bumps the project's lower bound to the eligible
release (for example, `>=3.15.4, <3.16`) while keeping one supported minor line.
The completion helper verifies patch-specific bounds and rejects immature migrations, and a
Required CI regression check rejects non-exact or pre-patch-4 runtime pins in the
combined queue tree, including stale PRs that passed checks before this policy.

A native GitHub merge queue removes the repeated rebase race:
after one PR merges, GitHub tests the next queued candidate against the new
`main`, without waiting for another Renovate execution. Renovate's platform
automerge adds eligible PRs to the queue. Real conflicts and failed checks still
need investigation; neither is overridden by the queue.

`Validate containers` runs on both `pull_request` and `merge_group` events. Queue
validation compares `merge_group.base_sha` with the checked-out queue revision,
so all changes in the candidate select their affected images and dependents.
Version validation uses that same base. Payloads, native architecture builds,
runtime checks, vulnerability admission, and the fail-closed `Required CI`
aggregate run as usual. Queue validation does not publish images; publication
starts after the merge reaches `main`.

Queue admission requires repository write access. Adding a PR to the queue
authorizes its combined code to run the privileged nested-container runtime
checks, including when that PR originated in a fork. Review fork changes before
enqueueing them. Queue validation uses read-only workflow permissions and does
not receive publication credentials.

### One-time repository activation

Workflow support must be merged before enabling this rule. An administrator
then opens [Settings → Rules → Rulesets](https://github.com/Strukturpiloten/containers/settings/rules)
and creates an active branch ruleset named `Merge queue`, targeting the default
branch, with an empty bypass list and **Require merge queue** enabled.

Use these initial settings:

| Setting | Value |
| --- | --- |
| Merge method | Squash |
| Build concurrency | 1 |
| Only merge non-failing pull requests | Enabled (`ALLGREEN`) |
| Status check timeout | 180 minutes |
| Minimum pull requests to merge | 1 |
| Maximum pull requests to merge | 1 |
| Wait time for minimum group size | 0 minutes |

Keep **Allow auto-merge** enabled in the repository's general settings. Keep
`Required CI` required in the effective default-branch rules, including when that
requirement is inherited from the organisation. Keep the review, history, and
code quality rules. Disable **Require branches to be up to date** in every
applicable ruleset: the queue validates the current integration result, so
eligible PRs do not need repeated manual branch updates. These settings are repository state,
not something that merging the workflow file enables automatically.

After activation, check the merge queue and Actions for `merge_group` runs. A
successful candidate should merge and the next candidate should start without
another Renovate rebase. If there is no queue run, first check that this rule is
active, the PR has auto-merge enabled, and its required PR checks passed. If a
candidate fails, inspect its failing job; do not bypass `Required CI`. Renovate
still resolves eligible branch conflicts and discovers new upstream versions on
its normal runs. No daily rebase-button operation is part of this process.

Matching Docker and Podman distro digest inputs share a PR per upstream image
and release line. Existing Docker-prefixed group names are retained for branch
continuity. Distinct distro releases and the source-built Podman Fedora-minimal
base remain separate. Manual-review policies for other dependency types remain
unchanged.

# Build and publication boundaries

Each image's reusable publication workflow waits for that image's native builds.
A failed image does not block unrelated images. Up to four image workflows run
at once, each with at most two architecture builds; PR builds run eight at once.
Dependency stages still enforce order. A selected dependency without a valid
same-run result causes its dependent build to fail.

`build.payload` optionally references a private payload manifest. Payload builds
are deduplicated by manifest and architecture, with one OCI archive shared by
rootful/rootless consumers in the same workflow run. The importer verifies source
revision, manifest hash, architecture, and archive hash before importing into
local build storage. There is no registry fallback or public release for these
payloads. A changed payload must be declared in each consumer's `inputs`.

Archive transport artifacts last one day; they are intermediate workflow data,
not a long-term release record. Public image digests and release evidence are
produced by the normal publication and finalization jobs.

# Modules

The [operations guide](operations.md#module-map) maps the current planning, payload, runtime, vulnerability, publication, and maintenance modules to their responsibilities.

- `scripts/container_engine.py`: CLI, planning, and workflow orchestration.
- `scripts/workflow_config.py`: canonical automation settings.
- `scripts/build_payloads.py`: private payload validation and evidence-bound transfer.
- `scripts/promotion.py`: publication identity and freshness ordering.

Rollback uses an expected-current-digest guard. Registry tag updates are not an
atomic compare-and-swap operation: coordinate manual publishers and queued runs
when performing an incident rollback.
