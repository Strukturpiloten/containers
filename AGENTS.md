# Containers contributor guide

Read [CONTRIBUTING.md](CONTRIBUTING.md) and [docs/operations.md](docs/operations.md) before changing this repository. Work from the repository root in a dedicated task worktree. Check its branch and status before editing and preserve other contributors' changes. Keep task work out of the shared Git stash.

## Agent coordination

Follow the [shared Orca agent guide](docs/development/orca-agents.md) and the repo-local [Codex configuration](.codex/config.toml). The local profiles are [implementation_worker](.codex/agents/implementation-worker.toml), [integration_worker](.codex/agents/integration-worker.toml), [presentation_worker](.codex/agents/presentation-worker.toml), [reviewer](.codex/agents/reviewer.toml), [specification_researcher](.codex/agents/specification-researcher.toml), and [verifier](.codex/agents/verifier.toml). BoxFerry owns these eight shared files. Containers and Website keep their own operating workflows.

Work with BoxFerry Architect (Astra xhigh), Development, Maintenance, and Integration under the shared limit of four workers across eight projects, including nested workers and reservations. Keep handoffs direct and quiet, update the shared record when a decision or outcome changes, and use one event-first monitor with Luna medium for routine reads. Follow existing grants and explicit approval limits. Reuse evidence only when its revision, scope, and environment match.

Designate one Git and GitHub writer. The writer checks the live target, state, and authority immediately before each write. In coordinated BoxFerry work, Integration holds write custody and opens pull requests after independent verification and Architect clearance. Only the designated writer may remove a clean, inactive task worktree after confirming its changes are included. Preserve local commits, ignored data, and evidence, then verify removal.

Use `tmp/<task-id>/<worker-id>/` in the checkout for temporary files. Where supported, set an absolute `TMPDIR` for each command. Clear verified disposable task data and account for retained evidence. Follow the [operations guide](docs/operations.md#local-cleanup-and-evidence-lifetime) for interrupted container stores and mounts.

## Sources and generated files

Image definitions live in `images/<family>/<image>/container.yaml`. Read the family README and [docs/choosing-images.md](docs/choosing-images.md) before changing an image. Validate metadata against `container.schema.json`, pin external bases by digest, and preserve internal dependency and runtime boundaries. Image builds use the repository root as context.

Edit `.github/workflow-templates/` and `.github/automation.yml` for workflow changes. Regenerate the checked-in `.github/workflows/` files after changing workflow inputs or the internal dependency graph.

```sh
uv run --frozen --python 3.14 python -m scripts.container_engine generate-workflow
uv run --frozen --python 3.14 python -m scripts.container_engine generate-workflow --check
```

Review generated changes alongside their source inputs. The catalogue reports build and runtime observations as unknown when evidence is absent.

## Checks and review

Before opening or updating an ordinary pull request, run applicable formatting, lint, and whitespace checks for the entire candidate diff, including new files, and repeat them after edits. Use `git diff --check BASE_COMMIT`, where `BASE_COMMIT` is the merge base with the current default branch. Check untracked files separately until they appear in the diff. For changed Python files use the locked Ruff commands.

```sh
uv run --frozen --python 3.14 ruff format --check path/to/changed.py
uv run --frozen --python 3.14 ruff check --no-fix path/to/changed.py
```

For metadata or generator changes, use the relevant `validate` and `generate-workflow --check` commands in [operations](docs/operations.md#test-a-change). Ordinary local tests and full local CI are optional. Follow any explicit qualification requirements, use a suitable host for container runtime checks, and record the architectures, profiles, and skips. Count runtime coverage only for checks that ran.

Have an independent reviewer compare the actual diff and evidence against the candidate revision and scope. Explain behavior and evidence in the pull request. Follow protected-branch review requirements, hosted `Required CI`, and the normal merge queue. Use matching hosted evidence to substantiate publication and registry claims.

## Release operations

Get explicit owner approval before opening or merging release or deployment pull requests, deliberately releasing images, deploying manually, or introducing or changing deployment behavior. Already authorized automatic publication on eligible ordinary protected merges may continue.

Publication, promotion, rollback, workflow dispatch, and reruns change remote state. Use [release operations](docs/operations.md#promotion-release-and-rollback), inspect the target and matching source, run, and digest evidence, and obtain the authority required for the action. Preserve image holds and require same-run evidence bound to the exact revision and immutable digest. Coordinate publishers before rollback and follow the documented guard and verification steps.
