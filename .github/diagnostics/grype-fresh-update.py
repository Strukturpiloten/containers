"""Prepare and check the isolated #1008 Grype timing diagnostic."""

# ruff: noqa: INP001

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import zlib
from contextlib import suppress
from hashlib import sha256
from pathlib import Path, PurePosixPath
from secrets import token_hex
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs, urlsplit
from zipfile import BadZipFile, ZipFile

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

BASE = "861f8f77141466e7a6af16dcd08a711f871d0fc1"
BASE_TREE = "233f8dc39ee10fb09aba44182ea9eafe9a303ee2"
BRANCH = "TheRealBecks/issue1008-grype-fresh-update-861f8f77"
REPO = 1275248129
OWNER = 1497405
IMAGE = "docker-29-rootful"
PAYLOAD = "docker-29-payload"
MANIFEST = "images/docker/upstream/29/payload.yaml"
ARCHITECTURES = {"amd64": ("x86_64", "ubuntu-26.04"), "arm64": ("aarch64", "ubuntu-26.04-arm")}
STOCK = Path(".github/actions")
DIAGNOSTIC = Path(".github/diagnostics")
ADDITIONS = {
    f"A\t{DIAGNOSTIC}/grype-fresh-update.py",
    "A\t.github/workflow-templates/grype-fresh-update.yml.j2",
    "A\t.github/workflows/grype-fresh-update.yml",
}
TIMING_FAILURE = "timing-evidence-failure"
TIMING_OUTCOMES = (TIMING_FAILURE, "fresh-eligible", "no-update", "uncorroborated-acquisition", "source-mismatch")
TIMING_IDENTITY = re.compile(r"[1-9][0-9]*:1:[0-9a-f]{40}:(?:amd64|arm64):[0-9a-f]{32}")
TIMING_INVOCATION = re.compile(r"grype-fresh-update\.[A-Za-z0-9]{10}")
PREPARATION_MEMBER = "grype-preparation.raw"
ACCEPTANCE_MEMBER = "grype-acceptance.raw"
STATUS_MEMBER = "grype-db.json"
EVIDENCE_LIMIT = 16384

# Linux uptime is monotonic. Read it with a Bash builtin so each marker avoids a subprocess.
UPDATE_LOOP = r"""
grype_work="$(mktemp -d "${RUNNER_TEMP}/grype-fresh-update.XXXXXXXXXX")"
cleanup_grype() {
  local rc=$?
  rm -rf -- "$grype_work" && [[ ! -e "$grype_work" && ! -L "$grype_work" ]] || exit 1
  exit "$rc"
}
trap cleanup_grype EXIT
export GRYPE_DB_CACHE_DIR="$grype_work/db"
mkdir -- "$GRYPE_DB_CACHE_DIR"
empty_check="$(find "$GRYPE_DB_CACHE_DIR" -mindepth 1 -print -quit)"
[[ -z "$empty_check" ]]
timing_valid=true
echo 'Grype fresh update: verified empty initial cache' || timing_valid=false
read_uptime() {
  local uptime
  if read -r uptime _ 2>/dev/null < /proc/uptime && [[ "$uptime" =~ ^[0-9]+\.[0-9]{2}$ ]]; then
    printf -v "$1" '%s' "$uptime"
  else
    printf -v "$1" '%s' unavailable
    timing_valid=false
  fi
}
read_uptime loop_start
for attempt in 1 2 3; do
  update_exit=0
  if ! { exec {update_log_fd}>"$grype_work/$attempt.log"; } 2>/dev/null; then
    update_log_fd=1
    timing_valid=false
  fi
  read_uptime 'attempt_start[attempt]'
  grype db update >&"$update_log_fd" 2>&1 || update_exit=$?
  read_uptime 'attempt_end[attempt]'
  if (( update_log_fd != 1 )); then
    exec {update_log_fd}>&- || timing_valid=false
  fi
  attempt_exit[attempt]=$update_exit
  retry_delay[attempt]=0
  if (( update_exit == 0 || attempt == 3 )); then
    break
  fi
  echo "Grype database update failed (attempt ${attempt}/3); retrying in 3 seconds" >&2
  retry_delay[attempt]=3
  sleep 3
done
read_uptime loop_end
printf 'Grype update loop: start_s=%s end_s=%s attempts=%s last_exit=%s\n' \
  "$loop_start" "$loop_end" "$attempt" "$update_exit" || timing_valid=false
for ((index=1; index<=attempt; index++)); do
  printf 'Grype update attempt=%s start_s=%s end_s=%s exit=%s retry_delay_s=%s\n' \
    "${index}" "${attempt_start[index]}" "${attempt_end[index]}" "${attempt_exit[index]}" "${retry_delay[index]}" \
    || timing_valid=false
  cat "$grype_work/$index.log" || timing_valid=false
done
if (( update_exit != 0 )); then
  echo 'Grype fresh update: timing-outcome=stock-update-failure' || :
  echo 'Grype database update failed after 3 attempts' >&2
  exit 1
fi
"""


def _require(condition: object, message: str) -> None:
    if not condition:
        raise SystemExit(message)


def _git(*args: str) -> str:
    return subprocess.check_output(["/usr/bin/git", "--no-replace-objects", *args], text=True)  # noqa: S603


def _write_evidence(record: bytes) -> bool:
    with suppress(OSError):
        return os.write(1, record) == len(record)
    return False


def _verify_opening(env: Mapping[str, str], event: dict[str, Any]) -> str:
    pull = event["pull_request"]
    head = pull["head"]["sha"]
    revision = env["GITHUB_SHA"]
    _require(
        env["GITHUB_EVENT_NAME"] == "pull_request"
        and env["GITHUB_RUN_ATTEMPT"] == "1"
        and env["GITHUB_ACTOR_ID"] == str(OWNER)
        and event["sender"]["id"] == pull["user"]["id"] == OWNER
        and event["action"] == "opened"
        and pull["draft"] is True
        and event["repository"]["id"] == pull["base"]["repo"]["id"] == pull["head"]["repo"]["id"] == REPO
        and pull["base"]["ref"] == "main"
        and pull["base"]["sha"] == BASE
        and pull["head"]["ref"] == BRANCH
        and pull["body"] == f"containers-grype-fresh-update-v1 {head}"
        and all(re.fullmatch(r"[0-9a-f]{40}", sha) for sha in (head, revision)),
        "Expected the selected same-repository draft opening and first attempt.",
    )
    _require(
        _git("rev-parse", "HEAD").strip() == revision
        and _git("rev-list", "--parents", "-n", "1", revision).split() == [revision, BASE, head]
        and _git("rev-parse", f"{BASE}^{{tree}}").strip() == BASE_TREE
        and _git("rev-parse", f"{revision}^{{tree}}") == _git("rev-parse", f"{head}^{{tree}}"),
        "Draft checkout does not match the reviewed base, head and tested graph.",
    )
    delta = _git("diff", "--name-status", "--no-renames", BASE, revision).splitlines()
    _require(len(delta) == len(ADDITIONS) and set(delta) == ADDITIONS, "Unexpected diagnostic paths.")
    arch = env["EXPECTED_ARCH"]
    _require((os.uname().machine, env["RUNNER_LABEL"]) == ARCHITECTURES[arch], "Unexpected runner architecture.")
    tree = _git("rev-parse", "HEAD^{tree}").strip()
    run_id = env.get("GITHUB_RUN_ID", "")
    if re.fullmatch(r"[1-9][0-9]*", run_id):
        with suppress(OSError):
            identity = f"{run_id}:1:{revision}:{arch}:{token_hex(16)}"
            if _write_evidence(f"Grype diagnostic: source={revision} tree={tree} preparation={identity}\n".encode()):
                return identity
    return ""


def _replace_once(text: str, old: str, new: str) -> str:
    _require(text.count(old) == 1, f"Expected one signed action anchor: {old.splitlines()[0]}")
    return text.replace(old, new, 1)


def _remove_steps(text: str, first: str, following: str | None) -> str:
    leading, sep, remainder = text.partition(f"    - name: {first}\n")
    _require(bool(sep), f"Missing signed step: {first}")
    if following is None:
        return leading.rstrip() + "\n"
    _, sep, trailing = remainder.partition(f"    - name: {following}\n")
    _require(bool(sep), f"Missing signed step: {following}")
    return leading + sep + trailing


def _instrument_scan(scan: str, identity: str) -> str:
    arch_env = "        ARCHITECTURE: ${{ inputs.architecture }}\n"
    scan = _replace_once(scan, arch_env, arch_env + f"        GRYPE_FRESH_IDENTITY: {json.dumps(identity)}\n")
    start = "        for attempt in 1 2 3; do\n"
    end = "        export GRYPE_DB_AUTO_UPDATE=false\n"
    left, start_found, loop = scan.partition(start)
    _, end_found, right = loop.partition(end)
    _require(bool(start_found and end_found), "Signed retry loop boundaries missing.")
    timed = "".join("        " + line + "\n" for line in UPDATE_LOOP.strip("\n").splitlines())
    status = '        grype db status -o json > "$OUTPUT_DIR/grype-db.json"\n'
    outcome = """\
        grype db status -o json > "$OUTPUT_DIR/grype-db.json" || {
          db_status_exit=$?
          echo 'Grype fresh update: timing-outcome=stock-status-failure' || :
          exit "$db_status_exit"
        }
        invocation="${grype_work##*/}"
        timing_evidence="$OUTPUT_DIR/grype-timing-$invocation.raw"
        (
          set -o noclobber
          python3 -I .github/diagnostics/grype-fresh-update.py verify-db \\
            "$grype_work/$attempt.log" "$timing_valid" "$invocation" > "$timing_evidence"
        ) ||
          { echo 'Grype fresh update: timing-outcome=timing-evidence-failure' || :; }
"""
    return _replace_once(
        left + timed + end + right,
        status,
        outcome,
    )


def _prepare_actions(identity: str) -> None:
    for action in ("scan-vulnerabilities", "build-arch-image"):
        path = STOCK / action / "action.yml"
        stock = _git("show", f"{BASE}:{path}")
        _require(path.read_text() == stock, f"Stock action changed: {path}")
        relative = Path(".grype-actions") / action / "action.yml"
        target = DIAGNOSTIC / relative
        _require(
            target.resolve() == DIAGNOSTIC.resolve() / relative and (not target.exists() or target.is_file()),
            "Unexpected projected action path.",
        )
        target.parent.mkdir(parents=True, exist_ok=True)
        target.unlink(missing_ok=True)
        target.write_text(
            _instrument_scan(stock, identity) if action == "scan-vulnerabilities" else _project_build(stock)
        )


def _project_build(build: str) -> str:
    build = _remove_steps(build, "Download build plan", "Install uv")
    build = _remove_steps(build, "Download internal dependency build results", "Build image archive")
    build = _remove_steps(build, "Upload scanner debug evidence", "Retain vulnerability report for publication")
    build = _remove_steps(build, "Upload architecture image archive", None)
    return _replace_once(
        build,
        "uses: ./.github/actions/scan-vulnerabilities",
        "uses: ./.github/diagnostics/.grype-actions/scan-vulnerabilities",
    )


def _project_plan(path: Path, env: Mapping[str, str]) -> None:
    plan = json.loads(path.read_text())
    arch = env["EXPECTED_ARCH"]
    expected_build = [
        {"name": IMAGE, "arch": native, "runner": runner, "stage": 0, "payloadName": PAYLOAD}
        for native, (_, runner) in ARCHITECTURES.items()
    ]
    expected_payload = [
        {"name": PAYLOAD, "arch": native, "runner": runner, "manifest": MANIFEST}
        for native, (_, runner) in ARCHITECTURES.items()
    ]
    _require(
        plan["sourceRevision"] == env["GITHUB_SHA"]
        and [image["name"] for image in plan["images"]] == [IMAGE]
        and plan["images"][0]["dependencies"]["internal"] == []
        and plan["smokeBuildMatrix"]["include"] == expected_build
        and plan["payloadMatrix"]["include"] == expected_payload,
        "Diagnostic selection exceeds the two expected native Docker 29 rows.",
    )
    entry = next(row for row in expected_build if row["arch"] == arch)
    plan["smokeBuildMatrix"]["include"] = [entry]
    plan["payloadMatrix"]["include"] = [row for row in expected_payload if row["arch"] == arch]
    del plan["stageMatrices"]
    plan["eventName"] = "pull_request"
    plan["selection"]["noCache"] = False
    path.write_text(json.dumps(plan, indent=2) + "\n")
    with Path(env["GITHUB_OUTPUT"]).open("a") as output:
        output.write(f"entry={json.dumps(entry, separators=(',', ':'))}\n")


def _db_timing_outcome(cache: Path, report: Path, update_log: Path) -> str:
    messages = update_log.read_bytes().split(b"\n")[:-1]
    if b"No vulnerability database update available" in messages:
        return "no-update"
    if b"Vulnerability database updated to latest version!" not in messages:
        return "uncorroborated-acquisition"
    status = json.loads(report.read_text())
    db = cache / "6" / "vulnerability.db"
    metadata = db.with_name("import.json")
    if not (
        cache.is_dir()
        and cache.resolve() == cache
        and db.parent.resolve() == db.parent
        and status["valid"] is True
        and status["path"] == str(db)
        and all(path.is_file() and not path.is_symlink() and path.stat().st_size for path in (db, metadata))
    ):
        return "uncorroborated-acquisition"
    receipt = json.loads(metadata.read_text())
    source = urlsplit(status["from"])
    checksums = parse_qs(source.query, keep_blank_values=True).get("checksum", [])
    if not (
        receipt["source"] == status["from"]
        and re.fullmatch(r"xxh64:[0-9a-f]{16}", receipt["digest"])
        and source.scheme == "https"
        and source.netloc == "grype.anchore.io"
        and re.fullmatch(r"/databases/v6/vulnerability-db_[^/]+\.tar\.zst", source.path)
        and len(checksums) == 1
        and re.fullmatch(r"sha256:[0-9a-f]{64}", checksums[0])
    ):
        return "source-mismatch"
    return "fresh-eligible"


def _active_identity(env: Mapping[str, str]) -> str:
    identity = env.get("GRYPE_FRESH_IDENTITY", "")
    revision = env.get("SOURCE_REVISION")
    subject = f"{env.get('GITHUB_RUN_ID')}:{env.get('GITHUB_RUN_ATTEMPT')}:{revision}:{env.get('ARCHITECTURE')}"
    if (
        revision == env.get("GITHUB_SHA")
        and TIMING_IDENTITY.fullmatch(identity)
        and identity.rsplit(":", 1)[0] == subject
    ):
        return identity
    return ""


def _timing_frames(identity: str, invocation: str, outcome: str) -> tuple[bytes, bytes]:
    subject = f"{identity} {invocation} {outcome}\n"
    return (f"grype-timing-result {subject}".encode(), f"grype-timing-complete {subject}".encode())


def _accept_timing(raw: bytes, identity: str, invocation: str) -> str:
    if TIMING_IDENTITY.fullmatch(identity) and TIMING_INVOCATION.fullmatch(invocation):
        for outcome in TIMING_OUTCOMES:
            if raw == b"".join(_timing_frames(identity, invocation, outcome)):
                return outcome
    return TIMING_FAILURE


def _preparation_record(identity: str, runner: str) -> bytes:
    return f"grype-preparation {identity} {runner}\n".encode()


def _write_new(path: Path, record: bytes) -> bool:
    with suppress(OSError), path.open("xb", buffering=0) as output:
        return output.write(record) == len(record)
    return False


def _retain_live_preparation(identity: str, env: Mapping[str, str]) -> str:
    # This workflow step owns both the live receipt and its step output. The projected actions own neither.
    if identity and _write_new(
        Path(env["RUNNER_TEMP"]) / PREPARATION_MEMBER, _preparation_record(identity, env["RUNNER_LABEL"])
    ):
        record = f"preparation={identity}\n".encode()
        with suppress(OSError), Path(env["GITHUB_OUTPUT"]).open("ab", buffering=0) as output:
            if output.write(record) == len(record):
                return identity
    return ""


def _prepare(env: Mapping[str, str], event: dict[str, Any]) -> None:
    _prepare_actions(_retain_live_preparation(_verify_opening(env, event), env))


def _preparation_identity(raw: bytes, subject: str, runner: str) -> str:
    _, _, fields = raw.decode("ascii").partition(" ")
    identity, _, _ = fields.partition(" ")
    if (
        TIMING_IDENTITY.fullmatch(identity)
        and identity.rsplit(":", 1)[0] == subject
        and ARCHITECTURES[identity.split(":")[3]][1] == runner
        and raw == _preparation_record(identity, runner)
    ):
        return identity
    return ""


def _measure_evidence(names: list[str], read: Callable[[str], bytes], identity: str) -> tuple[str, bytes]:
    status_raw = read(STATUS_MEMBER)
    status = json.loads(status_raw)
    db_path = PurePosixPath(status["path"])
    if (
        not db_path.is_absolute()
        or str(db_path) != status["path"]
        or ".." in db_path.parts
        or db_path.parts[-3:] != ("db", "6", "vulnerability.db")
    ):
        return TIMING_FAILURE, b""
    invocation = db_path.parents[2].name
    name = f"grype-timing-{invocation}.raw"
    if not TIMING_INVOCATION.fullmatch(invocation) or [
        item for item in names if item.startswith("grype-timing-") and item.endswith(".raw")
    ] != [name]:
        return TIMING_FAILURE, b""
    raw = read(name)
    outcome = _accept_timing(raw, identity, invocation)
    if outcome == "fresh-eligible" and status.get("valid") is not True:
        return TIMING_FAILURE, b""
    acceptance = (
        f"grype-acceptance {identity} {invocation} {outcome} "
        f"{sha256(status_raw).hexdigest()} {sha256(raw).hexdigest()}\n"
    ).encode()
    return outcome, acceptance


def _audit_timing(env: Mapping[str, str]) -> str | None:
    with suppress(OSError, ValueError, TypeError, KeyError):
        temp = Path(env["RUNNER_TEMP"])
        evidence = temp / "vulnerability-evidence"
        subject = ":".join(env[key] for key in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_SHA", "EXPECTED_ARCH"))
        prep = (temp / PREPARATION_MEMBER).read_bytes()
        identity = _preparation_identity(prep, subject, env["RUNNER_LABEL"])
        if (
            identity
            and identity == env.get("GRYPE_EXPECTED_PREPARATION")
            and _write_new(evidence / PREPARATION_MEMBER, prep)
        ):
            outcome, acceptance = _measure_evidence(
                [path.name for path in evidence.iterdir()], lambda name: (evidence / name).read_bytes(), identity
            )
            if acceptance and _write_new(evidence / ACCEPTANCE_MEMBER, acceptance):
                return outcome
    return None


def _verify_artifact(archive: Path, subject: str, runner: str) -> str:
    with (
        suppress(OSError, ValueError, TypeError, KeyError, BadZipFile, RuntimeError, EOFError, zlib.error),
        ZipFile(archive) as evidence,
    ):
        names = evidence.namelist()

        def read(name: str) -> bytes:
            info = evidence.getinfo(name)
            if names.count(name) != 1 or info.file_size > EVIDENCE_LIMIT:
                message = "Ambiguous or oversized Grype evidence member."
                raise ValueError(message)
            return evidence.read(info)

        identity = _preparation_identity(read(PREPARATION_MEMBER), subject, runner)
        if identity:
            outcome, acceptance = _measure_evidence(names, read, identity)
            if acceptance and read(ACCEPTANCE_MEMBER) == acceptance:
                return outcome
    return TIMING_FAILURE


def _report_timing(env: Mapping[str, str], update_log: Path, invocation: str, *, timing_valid: bool) -> None:
    identity = _active_identity(env)
    cache = Path(env["GRYPE_DB_CACHE_DIR"])
    _require(
        identity
        and TIMING_INVOCATION.fullmatch(invocation)
        and update_log.parent == cache.parent
        and cache.parent.name == invocation,
        "Missing current Grype timing identity.",
    )
    outcome = TIMING_FAILURE
    if timing_valid:
        with suppress(OSError, ValueError, KeyError, TypeError):
            outcome = _db_timing_outcome(cache, Path(env["OUTPUT_DIR"]) / "grype-db.json", update_log)
    result, completion = _timing_frames(identity, invocation, outcome)
    _require(_write_evidence(result), "Could not write Grype timing result.")
    _require(_write_evidence(completion), "Could not write Grype timing completion.")


if __name__ == "__main__":
    env = os.environ
    match sys.argv[1:]:
        case ["prepare"]:
            _prepare(env, json.loads(Path(env["GITHUB_EVENT_PATH"]).read_text()))
        case ["plan", plan_path]:
            _project_plan(Path(plan_path), env)
        case ["verify-db", log_path, timing_valid, invocation]:
            _report_timing(env, Path(log_path), invocation, timing_valid=timing_valid == "true")
        case ["audit-timing"]:
            outcome = _audit_timing(env)
            _write_evidence(f"Grype fresh update: timing-outcome={outcome or TIMING_FAILURE}\n".encode())
            if outcome is None:
                raise SystemExit(1)
        case ["verify-artifact", archive, run_id, attempt, revision, arch, runner]:
            outcome = _verify_artifact(Path(archive), f"{run_id}:{attempt}:{revision}:{arch}", runner)
            sys.stdout.write(f"{outcome}\n")
        case _:
            message = "Expected prepare, plan, verify-db, audit-timing or verify-artifact."
            raise SystemExit(message)
