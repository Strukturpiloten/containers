"""Validate metadata and plan dependency-aware container monorepo builds."""

from __future__ import annotations

import argparse
import datetime as dt
import fnmatch
import hashlib
import http
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict, deque
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, NoReturn, cast

import yaml
from jinja2 import Environment, FileSystemLoader, StrictUndefined

from scripts import build_payloads, ci_scope, docker_conformance_scope
from scripts.metadata_schema import MetadataSchemaError, validate_metadata_schema
from scripts.policy import (
    canonical_build_tag,
    compare_semver,
    normalize_version,
    promotion_tags,
    semver_tags,
    unique_tags,
)
from scripts.promotion import (
    REVISION_ANNOTATION,
    RUN_ATTEMPT_ANNOTATION,
    RUN_ID_ANNOTATION,
    PublicationIdentity,
    require_fresh_promotion,
)
from scripts.workflow_config import RUNNERS, load_config

if TYPE_CHECKING:
    from collections.abc import Sequence


PUBLISH_WORKFLOW_PATH = Path(".github/workflows/publish-images.yml")
PUBLISH_WORKFLOW_TEMPLATE_PATH = Path(".github/workflow-templates/publish-images.yml.j2")
OCI_LABELS_ENV_PATH = Path("shared/oci-labels.env")
GHCR_DESCRIPTION_LIMIT = 512
CONTAINER_SCHEMA_PATH = Path("container.schema.json")
IMAGES_GLOB = "images/**/container.yaml"
EXCLUDED_IMAGE_DIR = "_example"
GLOBAL_IMAGE_INPUTS = (
    ".containerignore",
    ".github/actions/build-arch-image/**",
    ".github/actions/finalize-release/**",
    ".github/actions/publish-image/**",
    ".github/actions/scan-vulnerabilities/**",
    ".github/actions/preflight-images/**",
    "security/**",
    "scripts/container_engine.py",
    "scripts/ci_scope.py",
    "scripts/docker_conformance_scope.py",
    "scripts/image_inputs.py",
    "scripts/runtime_tests.py",
    "scripts/oci_artifacts.py",
    "scripts/runtime_docker.py",
    "scripts/admission.py",
    "scripts/evidence_gate.py",
    "scripts/grype_pins.py",
    "scripts/maintenance.py",
    "scripts/release_evidence.py",
    "scripts/scan_sources.py",
    "scripts/vulnerability.py",
    "scripts/policy.py",
    "scripts/build_payloads.py",
    "scripts/workflow_config.py",
    ".github/automation.yml",
    "scripts/promotion.py",
)
SHA256_DIGEST_LENGTH = 71
GIT_SHA_LENGTH = 40
EXTERNAL_COMMAND_ATTEMPTS = 3
EXTERNAL_COMMAND_RETRY_DELAY_SECONDS = 120
LOWERCASE_HEX_DIGITS = frozenset("0123456789abcdef")
IMAGE_METADATA_PART_COUNT = 4

type JsonMap = dict[str, Any]
type JsonList = list[Any]


@dataclass(frozen=True)
class PlanOptions:
    """Inputs that influence image selection and workflow matrix generation."""

    event_name: str
    ref_name: str
    default_branch: str
    before: str | None
    sha: str
    max_stages: int | None
    scope: str = "all"
    target: str | None = None


@dataclass(frozen=True)
class _BuildResult:
    image_name: str
    image_ref: str
    version: str
    source_revision: str
    index_digest: str
    architecture_digests: dict[str, str]
    component_inputs: dict[str, Any]
    tags: Sequence[str]
    run_id: str
    run_attempt: str


@dataclass(frozen=True)
class _ReleaseCandidate:
    image_name: str
    image_ref: str
    version: str
    source_revision: str
    index_digest: str
    tags: Sequence[str]


@dataclass(frozen=True)
class _GitHubContext:
    actor: str
    event_name: str
    ref_name: str
    repository: str
    run_attempt: str
    run_id: str
    server_url: str
    sha: str
    token: str | None


class ContainerEngineError(Exception):
    """Raised when container metadata cannot produce a safe build plan."""


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[1]


def _repo_relative_path(path: Path) -> str:
    return path.relative_to(_repo_root()).as_posix()


def _oci_labels() -> dict[str, str]:
    """Load static OCI label values from shared/oci-labels.env."""
    env_path = _repo_root() / OCI_LABELS_ENV_PATH
    if not env_path.is_file():
        _fail(f"OCI labels env file not found: {OCI_LABELS_ENV_PATH}")

    labels: dict[str, str] = {}
    for line in env_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "=" not in stripped:
            _fail(f"Invalid line in {OCI_LABELS_ENV_PATH}: {line}")
        key, value = stripped.split("=", 1)
        labels[key.strip()] = value.strip()

    for required in ("OCI_LICENSES", "OCI_SOURCE", "OCI_VENDOR"):
        if required not in labels:
            _fail(f"{OCI_LABELS_ENV_PATH} must define {required}.")
    return labels


def _fail(message: str) -> NoReturn:
    raise ContainerEngineError(message)


def _write_stdout(message: str) -> None:
    sys.stdout.write(f"{message}\n")


def _write_stderr(message: str) -> None:
    sys.stderr.write(f"{message}\n")


def _write_github_outputs(outputs: dict[str, str]) -> None:
    output_path = os.environ.get("GITHUB_OUTPUT")
    lines = [f"{name}={value}" for name, value in outputs.items()]
    if output_path:
        with Path(output_path).open("a", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
        return

    _write_stdout("\n".join(lines))


def _required_env(name: str) -> str:
    value = os.environ.get(name)
    if value:
        return value

    _fail(f"Environment variable {name} is required.")


def _github_context(*, require_token: bool) -> _GitHubContext:
    token = _required_env("GITHUB_TOKEN") if require_token else os.environ.get("GITHUB_TOKEN")
    return _GitHubContext(
        actor=_required_env("GITHUB_ACTOR"),
        event_name=os.environ.get("GITHUB_EVENT_NAME", ""),
        ref_name=os.environ.get("GITHUB_REF_NAME", ""),
        repository=_required_env("GITHUB_REPOSITORY"),
        run_attempt=_required_env("GITHUB_RUN_ATTEMPT"),
        run_id=_required_env("GITHUB_RUN_ID"),
        server_url=os.environ.get("GITHUB_SERVER_URL", "https://github.com"),
        sha=_required_env("GITHUB_SHA"),
        token=token,
    )


def _tool(name: str) -> str:
    path = shutil.which(name)
    if path is None:
        _fail(f"Required executable not found on PATH: {name}.")
    return path


def _run(
    command: Sequence[str],
    *,
    input_text: str | None = None,
    capture_stdout: bool = False,
    attempts: int = 1,
    retry_delay_seconds: int = 0,
) -> str:
    if attempts < 1:
        _fail("Command attempts must be at least one.")
    if retry_delay_seconds < 0:
        _fail("Command retry delay cannot be negative.")

    for attempt in range(1, attempts + 1):
        result = subprocess.run(  # noqa: S603
            command,
            capture_output=capture_stdout,
            check=False,
            input=input_text,
            text=True,
        )
        if result.returncode == 0:
            return result.stdout if capture_stdout else ""
        if capture_stdout and result.stderr:
            _write_stderr(result.stderr.rstrip())
        if attempt < attempts:
            _write_stderr(
                f"External command attempt {attempt}/{attempts} failed with exit code {result.returncode}; "
                f"retrying in {retry_delay_seconds} seconds: {' '.join(command)}"
            )
            time.sleep(retry_delay_seconds)
            continue

        attempts_suffix = f" after {attempts} attempts" if attempts > 1 else ""
        _fail(f"Command failed with exit code {result.returncode}{attempts_suffix}: {' '.join(command)}")

    raise AssertionError


def _run_external(
    command: Sequence[str],
    *,
    input_text: str | None = None,
    capture_stdout: bool = False,
) -> str:
    return _run(
        command,
        input_text=input_text,
        capture_stdout=capture_stdout,
        attempts=EXTERNAL_COMMAND_ATTEMPTS,
        retry_delay_seconds=EXTERNAL_COMMAND_RETRY_DELAY_SECONDS,
    )


def _load_json(path: Path) -> JsonMap:
    with path.open("r", encoding="utf-8") as handle:
        value = json.load(handle)
    if not isinstance(value, dict):
        _fail(f"{path} must contain a JSON object.")
    return cast("JsonMap", value)


def _json_map(value: object) -> JsonMap | None:
    return cast("JsonMap", value) if isinstance(value, dict) else None


def _json_list(value: object) -> JsonList | None:
    return cast("JsonList", value) if isinstance(value, list) else None


def _string_list(value: object) -> list[str] | None:
    if not isinstance(value, list):
        return None

    values = cast("list[object]", value)
    if not all(isinstance(item, str) for item in values):
        return None
    return cast("list[str]", values)


def _json_map_items(mapping: JsonMap) -> list[tuple[str, object]]:
    return [(key, value) for key, value in mapping.items()]


def _entry(entry_json: str, *, require_arch: bool) -> tuple[str, str | None]:
    try:
        value = json.loads(entry_json)
    except json.JSONDecodeError as error:
        _fail(f"Matrix entry is not valid JSON: {error}")

    entry = _json_map(value)
    if entry is None:
        _fail("Matrix entry must be a JSON object.")

    image_name = entry.get("name")
    if not isinstance(image_name, str) or not image_name:
        _fail("Matrix entry must define a non-empty image name.")

    architecture = entry.get("arch")
    if require_arch and (not isinstance(architecture, str) or not architecture):
        _fail("Matrix entry must define a non-empty architecture.")

    return image_name, architecture if isinstance(architecture, str) and architecture else None


def _plan_image(plan: JsonMap, image_name: str) -> JsonMap:
    images = _json_list(plan.get("images"))
    if images is None:
        _fail("Build plan must define images as a list.")

    for image in images:
        image_metadata = _json_map(image)
        if image_metadata is not None and image_metadata.get("name") == image_name:
            return image_metadata

    _fail(f"Image {image_name} is not part of the build plan.")


def _optional_plan_image(plan: JsonMap, image_name: str) -> JsonMap | None:
    images = _json_list(plan.get("images", []))
    if images is None:
        return None
    for image in images:
        image_metadata = _json_map(image)
        if image_metadata is not None and image_metadata.get("name") == image_name:
            return image_metadata
    return None


def _image_build(image: JsonMap) -> JsonMap:
    build = image.get("build")
    build_metadata = _json_map(build)
    if build_metadata is None:
        _fail(f"Image {image.get('name', '<unknown>')} is missing build metadata.")
    return build_metadata


def _image_architectures(image: JsonMap) -> list[str]:
    architectures = _image_build(image).get("architectures")
    architecture_list = _string_list(architectures)
    if architecture_list is None:
        _fail(f"Image {image.get('name', '<unknown>')} has invalid build architectures.")
    return architecture_list


def _image_build_args(image: JsonMap) -> JsonMap:
    build_args = _image_build(image).get("args", {})
    build_args_map = _json_map(build_args)
    if build_args_map is None:
        _fail(f"Image {image.get('name', '<unknown>')} has invalid build args.")
    return build_args_map


def _internal_dependencies(image: JsonMap) -> list[JsonMap]:
    dependencies = image.get("dependencies", {})
    dependencies_map = _json_map(dependencies)
    if dependencies_map is None:
        return []
    internal_dependencies = _json_list(dependencies_map.get("internal", []))
    if internal_dependencies is None:
        return []
    return [dependency for dependency in (_json_map(item) for item in internal_dependencies) if dependency is not None]


def _split_image_digest(reference: str) -> tuple[str, str]:
    if "@" not in reference:
        return reference, ""
    image_name, digest = reference.split("@", 1)
    return image_name, digest


def _build_arg(name: str, value: str) -> list[str]:
    return ["--build-arg", f"{name}={value}"]


def _image_metadata_paths() -> list[Path]:
    return sorted(path for path in _repo_root().glob(IMAGES_GLOB) if EXCLUDED_IMAGE_DIR not in path.parts)


def _load_images() -> list[JsonMap]:
    images: list[JsonMap] = []

    for path in _image_metadata_paths():
        with path.open("r", encoding="utf-8") as handle:
            metadata = yaml.safe_load(handle)

        metadata_map = _json_map(metadata)
        if metadata_map is None:
            _fail(f"{_repo_relative_path(path)} must contain a YAML mapping.")

        metadata_file = _repo_relative_path(path)
        try:
            validate_metadata_schema(
                metadata_map,
                schema_path=_repo_root() / CONTAINER_SCHEMA_PATH,
                display_path=metadata_file,
            )
        except MetadataSchemaError as error:
            _fail(str(error))

        metadata_map["metadataFile"] = metadata_file
        images.append(metadata_map)

    names = [str(image.get("name", "")) for image in images]
    duplicate_names = sorted(name for name in set(names) if names.count(name) > 1)
    if duplicate_names:
        _fail(f"Duplicate image names: {', '.join(duplicate_names)}.")

    image_refs = [str(image.get("image", "")) for image in images]
    duplicate_image_refs = sorted(image_ref for image_ref in set(image_refs) if image_refs.count(image_ref) > 1)
    if duplicate_image_refs:
        _fail(f"Duplicate registry image references: {', '.join(duplicate_image_refs)}.")

    return images


def _require_string(metadata: JsonMap, key: str) -> str:
    value = metadata.get(key)
    if isinstance(value, str) and value:
        return value

    metadata_file = metadata.get("metadataFile", "container metadata")
    _fail(f"{metadata_file} must define a non-empty {key}.")


def _require_mapping(metadata: JsonMap, key: str) -> JsonMap:
    value = metadata.get(key)
    mapping = _json_map(value)
    if mapping is not None:
        return mapping

    metadata_file = metadata.get("metadataFile", "container metadata")
    _fail(f"{metadata_file} must define {key} as a mapping.")


def _require_array(metadata: JsonMap, key: str) -> list[Any]:
    value = metadata.get(key)
    array = _json_list(value)
    if array is not None:
        return array

    metadata_file = metadata.get("metadataFile", "container metadata")
    _fail(f"{metadata_file} must define {key} as a list.")


def _validate_build_paths(metadata_file: str, build: JsonMap) -> None:
    context = build.get("context")
    containerfile = build.get("containerfile")

    if not isinstance(context, str) or not context:
        _fail(f"{metadata_file} must define build.context.")

    if not isinstance(containerfile, str) or not containerfile:
        _fail(f"{metadata_file} must define build.containerfile.")

    repository_root = _repo_root().resolve()
    context_path = (_repo_root() / context).resolve()
    containerfile_path = (_repo_root() / containerfile).resolve()
    if not context_path.is_relative_to(repository_root) or not containerfile_path.is_relative_to(repository_root):
        _fail(f"{metadata_file} build paths must remain inside the repository.")

    if not context_path.is_dir():
        _fail(f"{metadata_file} build.context does not exist: {context}.")

    if not containerfile_path.is_file():
        _fail(f"{metadata_file} build.containerfile does not exist: {containerfile}.")


def _validate_architectures(metadata_file: str, build: JsonMap) -> None:
    architectures = build.get("architectures")
    architecture_list = _string_list(architectures)
    if not architecture_list:
        _fail(f"{metadata_file} must define at least one build.architectures entry.")

    unsupported_architectures = [architecture for architecture in architecture_list if architecture not in RUNNERS]
    if unsupported_architectures:
        _fail(f"{metadata_file} uses unsupported architectures: {', '.join(unsupported_architectures)}.")


def _validate_build_args(metadata_file: str, build: JsonMap) -> None:
    build_args = _json_map(build.get("args", {}))
    if build_args is None:
        _fail(f"{metadata_file} build.args must be a mapping.")

    for arg_name, arg_definition in _json_map_items(build_args):
        arg_definition_map = _json_map(arg_definition)
        if arg_definition_map is None:
            _fail(f"{metadata_file} build arg {arg_name} must be a mapping.")

        arg_type = arg_definition_map.get("type")
        if arg_type not in {"external-image", "internal-image", "static"}:
            _fail(f"{metadata_file} build arg {arg_name} uses unsupported type {arg_type}.")

        arg_value = arg_definition_map.get("value")
        if not isinstance(arg_value, str) or not arg_value:
            _fail(f"{metadata_file} build arg {arg_name} must define value.")

    runtime_base_arg = build.get("runtimeBaseArg")
    runtime_definition = _json_map(build_args.get(runtime_base_arg)) if isinstance(runtime_base_arg, str) else None
    if runtime_definition is None or runtime_definition.get("type") not in {"external-image", "internal-image"}:
        _fail(f"{metadata_file} build.runtimeBaseArg must reference an external-image or internal-image build arg.")


def _reference_matches_image(reference: str, image: str) -> bool:
    return reference.startswith((f"{image}:", f"{image}@"))


def _declared_image_args(build_args: JsonMap, arg_type: str) -> set[str]:
    declared: set[str] = set()
    for name, definition_candidate in _json_map_items(build_args):
        definition = _json_map(definition_candidate)
        if definition is not None and definition.get("type") == arg_type:
            declared.add(name)
    return declared


def _validate_internal_dependency_entries(
    metadata_file: str,
    entries: JsonList,
    build_args: JsonMap,
    image_names: set[str],
) -> set[str]:
    dependency_args: set[str] = set()
    for dependency_candidate in entries:
        dependency = _json_map(dependency_candidate)
        if dependency is None:
            _fail(f"{metadata_file} internal dependencies must be mappings.")

        dependency_name = dependency.get("image")
        dependency_arg = dependency.get("arg")
        if not isinstance(dependency_name, str) or not isinstance(dependency_arg, str):
            _fail(f"{metadata_file} internal dependencies must define image and arg.")
        if dependency_name not in image_names:
            _fail(f"{metadata_file} references unknown internal image {dependency_name}.")

        arg_definition = _json_map(build_args.get(dependency_arg))
        if arg_definition is None or arg_definition.get("type") != "internal-image":
            _fail(f"{metadata_file} internal dependency arg {dependency_arg} must use type internal-image.")

        arg_value = arg_definition.get("value")
        expected_image = f"ghcr.io/strukturpiloten/{dependency_name}"
        if not isinstance(arg_value, str) or not _reference_matches_image(arg_value, expected_image):
            _fail(f"{metadata_file} internal dependency {dependency_name} does not match build arg {dependency_arg}.")
        dependency_args.add(dependency_arg)
    return dependency_args


def _validate_external_dependency_entries(
    metadata_file: str,
    entries: JsonList,
    build_args: JsonMap,
) -> set[str]:
    dependency_args: set[str] = set()
    for dependency_candidate in entries:
        dependency = _json_map(dependency_candidate)
        if dependency is None:
            _fail(f"{metadata_file} external dependencies must be mappings.")

        dependency_arg = dependency.get("arg")
        dependency_image = dependency.get("image")
        if not isinstance(dependency_arg, str) or not isinstance(dependency_image, str):
            _fail(f"{metadata_file} external dependencies must define image and arg.")

        arg_definition = _json_map(build_args.get(dependency_arg))
        if arg_definition is None or arg_definition.get("type") != "external-image":
            _fail(f"{metadata_file} external dependency arg {dependency_arg} must use type external-image.")

        arg_value = arg_definition.get("value")
        if not isinstance(arg_value, str) or not _reference_matches_image(arg_value, dependency_image):
            _fail(f"{metadata_file} external dependency {dependency_image} does not match build arg {dependency_arg}.")
        dependency_args.add(dependency_arg)
    return dependency_args


def _validate_dependencies(metadata_file: str, image: JsonMap, image_names: set[str]) -> None:
    dependencies = _json_map(image.get("dependencies", {}))
    if dependencies is None:
        _fail(f"{metadata_file} dependencies must be a mapping.")

    internal_dependencies = _json_list(dependencies.get("internal", []))
    external_dependencies = _json_list(dependencies.get("external", []))

    if internal_dependencies is None:
        _fail(f"{metadata_file} dependencies.internal must be a list.")

    if external_dependencies is None:
        _fail(f"{metadata_file} dependencies.external must be a list.")

    build_args = _image_build_args(image)
    internal_args = _validate_internal_dependency_entries(metadata_file, internal_dependencies, build_args, image_names)
    external_args = _validate_external_dependency_entries(metadata_file, external_dependencies, build_args)
    declared_internal_args = _declared_image_args(build_args, "internal-image")
    declared_external_args = _declared_image_args(build_args, "external-image")
    if internal_args != declared_internal_args:
        _fail(f"{metadata_file} must declare exactly one internal dependency for every internal-image build arg.")
    if external_args != declared_external_args:
        _fail(f"{metadata_file} must declare exactly one external dependency for every external-image build arg.")


def _validate_inputs(metadata_file: str, image: JsonMap) -> None:
    image_inputs = _require_array(image, "inputs")
    if not all(isinstance(image_input, str) and image_input for image_input in image_inputs):
        _fail(f"{metadata_file} inputs must be non-empty strings.")

    build = _image_build(image)
    required_paths = [metadata_file, str(build["containerfile"])]
    if "payload" in build:
        required_paths.append(str(build["payload"]))
    for required_path in required_paths:
        if not any(_input_matches(str(pattern), required_path) for pattern in image_inputs):
            _fail(f"{metadata_file} inputs do not include required build path {required_path}.")


def _validate_version(metadata_file: str, image: JsonMap) -> None:
    version = _require_string(image, "version")
    try:
        semver_tags(version)
    except ValueError:
        _fail(f"{metadata_file} version must match SemVer major.minor.patch with an optional prerelease: {version}.")


def _podman_test(image: JsonMap) -> JsonMap | None:
    tests = _json_map(image.get("tests"))
    return _json_map(tests.get("podman")) if tests is not None else None


def _validate_docker_tests(metadata_file: str, image: JsonMap) -> None:
    name = str(image.get("name", ""))
    tests = _json_map(image.get("tests")) or {}
    docker_test = _json_map(tests.get("docker"))
    if name.startswith("docker-"):
        if docker_test is None:
            _fail(f"{metadata_file} must declare tests.docker.")
        expected_mode = "rootless" if name.endswith("-rootless") else "rootful" if name.endswith("-rootful") else None
        if expected_mode is None or docker_test.get("mode") != expected_mode:
            _fail(f"{metadata_file} tests.docker.mode must match the image name suffix.")
        if expected_mode == "rootful" and docker_test.get("outerPrivilege") != "privileged":
            _fail(f"{metadata_file} rootful Docker tests require a privileged outer container.")
    elif docker_test is not None:
        _fail(f"{metadata_file} declares a Docker test profile for a non-Docker image.")


def _validate_tests(metadata_file: str, image: JsonMap) -> None:
    _validate_docker_tests(metadata_file, image)
    name = str(image.get("name", ""))
    podman_test = _podman_test(image)
    if not name.startswith("podman-"):
        if podman_test is not None:
            _fail(f"{metadata_file} declares a Podman test profile for a non-Podman image.")
        return

    if podman_test is None:
        _fail(f"{metadata_file} must declare tests.podman.")

    mode = podman_test.get("mode")
    expected_mode = "rootless" if name.endswith("-rootless") else "rootful" if name.endswith("-rootful") else None
    if expected_mode is None or mode != expected_mode:
        _fail(f"{metadata_file} tests.podman.mode must match the image name suffix.")

    run_as_user = _json_map(_image_build_args(image).get("RUN_AS_USER", {}))
    expected_user = "podman" if mode == "rootless" else "root"
    if run_as_user is None or run_as_user.get("value") != expected_user:
        _fail(f"{metadata_file} RUN_AS_USER must be {expected_user} for Podman {mode} tests.")

    outer_privilege = podman_test.get("outerPrivilege")
    if mode == "rootful" and outer_privilege != "privileged":
        _fail(f"{metadata_file} rootful Podman tests require a privileged outer container.")


def _validate_image(image: JsonMap, image_names: set[str]) -> None:
    metadata_file = image["metadataFile"]
    for key in ("name", "image", "title", "description", "version"):
        _require_string(image, key)

    expected_image = f"ghcr.io/strukturpiloten/{image['name']}"
    if image["image"] != expected_image:
        _fail(f"{metadata_file} image must be {expected_image}.")

    _validate_version(metadata_file, image)
    build = _require_mapping(image, "build")
    _validate_build_paths(metadata_file, build)
    _validate_architectures(metadata_file, build)
    _validate_build_args(metadata_file, build)
    _validate_tests(metadata_file, image)
    _validate_dependencies(metadata_file, image, image_names)
    _validate_inputs(metadata_file, image)


def _validate_images(images: list[JsonMap]) -> None:
    if not images:
        _fail(f"No image metadata files found in {IMAGES_GLOB}.")

    image_names = {_require_string(image, "name") for image in images}
    for image in images:
        _validate_image(image, image_names)

    _topological_levels(images)
    try:
        build_payloads.plan_payloads(_repo_root(), images, RUNNERS)
    except build_payloads.PayloadError as error:
        _fail(str(error))


def _dependency_names(image: JsonMap) -> list[str]:
    dependencies = _json_map(image.get("dependencies", {}))
    if dependencies is None:
        return []

    internal_dependencies = _json_list(dependencies.get("internal", []))
    if internal_dependencies is None:
        return []

    names: list[str] = []
    for dependency_candidate in internal_dependencies:
        dependency = _json_map(dependency_candidate)
        if dependency is not None and isinstance(dependency.get("image"), str):
            names.append(dependency["image"])
    return names


def _topological_levels(images: list[JsonMap], selected_names: set[str] | None = None) -> list[list[str]]:
    selected = selected_names or {image["name"] for image in images}
    image_by_name = {image["name"]: image for image in images}
    dependencies_by_name: dict[str, set[str]] = {}
    dependents_by_name: dict[str, set[str]] = defaultdict(set)

    for name in selected:
        dependencies = {
            _dependency for _dependency in _dependency_names(image_by_name[name]) if _dependency in selected
        }
        dependencies_by_name[name] = dependencies
        for dependency in dependencies:
            dependents_by_name[dependency].add(name)

    ready = sorted(name for name, dependencies in dependencies_by_name.items() if not dependencies)
    levels: list[list[str]] = []
    processed: set[str] = set()

    while ready:
        levels.append(ready)
        next_ready: list[str] = []

        for name in ready:
            processed.add(name)
            for dependent in dependents_by_name[name]:
                dependencies_by_name[dependent].discard(name)
                if not dependencies_by_name[dependent]:
                    next_ready.append(dependent)

        ready = sorted({name for name in next_ready if name not in processed})

    unprocessed = selected - processed
    if unprocessed:
        _fail(f"Internal image dependency cycle detected: {', '.join(sorted(unprocessed))}.")

    return levels


def _changed_files(before: str | None, sha: str, event_name: str) -> list[str] | None:
    if event_name not in {"pull_request", "merge_group", "push"} or not before or not sha or set(before) == {"0"}:
        return None

    git = shutil.which("git")
    if git is None:
        _write_stderr("warning: git is unavailable; falling back to a full image rebuild.")
        return None

    # Keep both path endpoints so an input moved away still selects its original consumers.
    result = subprocess.run(  # noqa: S603
        [git, "-c", "diff.renames=false", "-C", str(_repo_root()), "diff", "--name-only", before, sha],
        capture_output=True,
        check=False,
        text=True,
    )
    if result.returncode != 0:
        _write_stderr(
            f"warning: could not inspect changed files for {before}..{sha}; falling back to a full image rebuild."
        )
        return None

    return result.stdout.splitlines()


def _input_matches(pattern: str, file_path: str) -> bool:
    # Input globs deliberately cover whole image and shared runtime directories.
    # Documentation beside those inputs is not copied into an image.
    parts = Path(file_path).parts
    if parts and parts[0] in {"images", "shared"} and (parts[-1] == "README.md" or "docs" in parts[1:-1]):
        return False
    if pattern.endswith("/**"):
        base = pattern.removesuffix("/**")
        return file_path == base or file_path.startswith(f"{base}/")

    return fnmatch.fnmatchcase(file_path, pattern)


def _image_family(image: JsonMap) -> str:
    metadata_file = image.get("metadataFile")
    if not isinstance(metadata_file, str):
        return ""
    parts = Path(metadata_file).parts
    return parts[1] if len(parts) >= IMAGE_METADATA_PART_COUNT and parts[0] == "images" else ""


def _manual_image_names(images: list[JsonMap], options: PlanOptions) -> tuple[set[str], str]:
    scope = options.scope or "all"
    target = (options.target or "").strip()
    if scope == "all":
        return (
            {image["name"] for image in images},
            "manual all-image rebuild",
        )

    if scope == "image":
        selected = {image["name"] for image in images if image.get("name") == target}
        if not selected:
            _fail(f"Manual image target does not exist: {target or '<empty>'}.")
        return selected, f"manual image rebuild: {target}"

    if scope == "family":
        selected = {image["name"] for image in images if _image_family(image) == target}
        if not selected:
            _fail(f"Manual image family does not exist: {target or '<empty>'}.")
        return selected, f"manual family rebuild: {target}"

    _fail(f"Unsupported manual build scope: {scope}.")


def _selected_images(  # noqa: PLR0911 - each independent event/transition has its own selection result
    images: list[JsonMap], options: PlanOptions
) -> tuple[set[str], list[str] | None, str]:
    if options.event_name == "schedule":
        return (
            {image["name"] for image in images if image.get("build", {}).get("scheduled", True) is not False},
            None,
            "daily scheduled security rebuild",
        )

    if options.event_name == "workflow_dispatch":
        selected, reason = _manual_image_names(images, options)
        return selected, None, reason

    files = _changed_files(before=options.before, sha=options.sha, event_name=options.event_name)
    if files is None:
        return {image["name"] for image in images}, None, "changed-file diff unavailable; safe full rebuild"

    if (
        options.event_name == "push"
        and options.ref_name == options.default_branch
        and options.before
        and {image["name"] for image in images} >= docker_conformance_scope.IMAGES
        and docker_conformance_scope.matches(_repo_root(), options.before, options.sha, files)
    ):
        return set(docker_conformance_scope.IMAGES), files, "initial DockerLens rootless fixture publication"

    if options.before and ci_scope.is_tool_only_change(_repo_root(), options.before, options.sha, files):
        selected: set[str] = set()
        reason = "CI tool versions changed; no container publication"
        if options.event_name != "push":
            missing = ci_scope.CANARY_IMAGES - {image["name"] for image in images}
            if missing:
                _fail(f"CI tool validation images are missing: {', '.join(sorted(missing))}.")
            selected = set(ci_scope.CANARY_IMAGES)
            reason = "CI tool versions changed; representative architecture validation"
        return selected, files, reason

    if any(_input_matches(pattern, changed_file) for pattern in GLOBAL_IMAGE_INPUTS for changed_file in files):
        return {image["name"] for image in images}, files, "global image-build input changed"

    selected = {
        image["name"]
        for image in images
        if any(_input_matches(pattern, changed_file) for pattern in image["inputs"] for changed_file in files)
    }
    reason = "image-specific or shared runtime input changed" if selected else "validation-only changes"
    return selected, files, reason


def _selected_image_names(images: list[JsonMap], options: PlanOptions) -> set[str]:
    selected, _files, _reason = _selected_images(images, options)
    return selected


def _expand_reverse_dependencies(images: list[JsonMap], selected_names: set[str]) -> set[str]:
    dependents: dict[str, set[str]] = defaultdict(set)
    for image in images:
        for dependency_name in _dependency_names(image):
            dependents[dependency_name].add(image["name"])

    expanded = set(selected_names)
    queue = deque(selected_names)

    while queue:
        name = queue.popleft()
        for dependent in dependents[name]:
            if dependent in expanded:
                continue
            expanded.add(dependent)
            queue.append(dependent)

    return expanded


def _normalize_image(image: JsonMap, level: int) -> JsonMap:
    build = image["build"]
    return {
        "name": image["name"],
        "version": normalize_version(image["version"]),
        "image": image["image"],
        "title": image["title"],
        "description": image["description"],
        "metadataFile": image["metadataFile"],
        "family": _image_family(image),
        "level": level,
        "build": {
            "context": build["context"],
            "containerfile": build["containerfile"],
            "architectures": build["architectures"],
            "runtimeBaseArg": build["runtimeBaseArg"],
            "args": build.get("args", {}),
            **({"payload": build["payload"]} if "payload" in build else {}),
        },
        "tests": image.get("tests", {}),
        "dependencies": image.get("dependencies", {"internal": [], "external": []}),
    }


def _matrix_payload_fields(image: JsonMap) -> JsonMap:
    manifest = _image_build(image).get("payload")
    if manifest is None:
        return {}
    record = build_payloads.load_manifest(_repo_root(), str(manifest))
    return {"payloadName": record["name"]}


def _matrix_image_test_fields(image: JsonMap) -> JsonMap:
    podman_test = _podman_test(image)
    if podman_test is None:
        return {}
    return {
        "podmanMode": podman_test["mode"],
        "podmanOuterPrivilege": podman_test["outerPrivilege"],
        "podmanNestedRuntime": podman_test.get("nestedRuntime", True),
    }


def _stage_build_matrix(selected_images: list[JsonMap], stage: int) -> JsonMap:
    entries: list[JsonMap] = []
    for image in selected_images:
        if image["level"] != stage:
            continue
        entries.extend(
            {
                "name": image["name"],
                "arch": architecture,
                "runner": RUNNERS[architecture],
                "stage": stage,
                **_matrix_image_test_fields(image),
                **_matrix_payload_fields(image),
            }
            for architecture in _image_architectures(image)
        )
    return {"include": entries}


def _stage_publish_matrix(selected_images: list[JsonMap], stage: int) -> JsonMap:
    entries: list[JsonMap] = [
        {
            "name": image["name"],
            "stage": stage,
            "buildMatrix": _stage_build_matrix([image], stage),
        }
        for image in selected_images
        if image["level"] == stage
    ]
    return {"include": entries}


def _smoke_build_matrix(selected_images: list[JsonMap]) -> JsonMap:
    entries: list[JsonMap] = []
    for image in selected_images:
        entries.extend(
            {
                "name": image["name"],
                "arch": architecture,
                "runner": RUNNERS[architecture],
                "stage": image["level"],
                **_matrix_image_test_fields(image),
                **_matrix_payload_fields(image),
            }
            for architecture in _image_architectures(image)
        )
    return {"include": entries}


def _build_plan(images: list[JsonMap], options: PlanOptions) -> JsonMap:
    direct_names, changed_files, selection_reason = _selected_images(images, options)
    selected_names = set(direct_names)
    selected_names = _expand_reverse_dependencies(images, selected_names)
    held_names = _expand_reverse_dependencies(
        images, {image["name"] for image in images if image.get("build", {}).get("githubActions", True) is False}
    )
    excluded_names = selected_names & held_names
    selected_names -= held_names
    reverse_dependency_names = selected_names - direct_names
    levels = _topological_levels(images, selected_names) if selected_names else []
    max_stages = options.max_stages or _stage_count(images)

    if len(levels) > max_stages:
        _fail(f"Build plan needs {len(levels)} dependency stages, but workflow supports {max_stages}.")

    level_by_name = {name: level_index for level_index, level in enumerate(levels) for name in level}
    selected_images = [
        _normalize_image(image, level_by_name[image["name"]])
        for image in sorted(
            (image for image in images if image["name"] in selected_names),
            key=lambda image: (level_by_name[image["name"]], image["name"]),
        )
    ]

    stage_matrices = [
        {
            "buildMatrix": _stage_build_matrix(selected_images, stage),
            "publishMatrix": _stage_publish_matrix(selected_images, stage),
        }
        for stage in range(max_stages)
    ]

    return {
        "schemaVersion": 1,
        "eventName": options.event_name,
        "refName": options.ref_name,
        "defaultBranch": options.default_branch,
        "sourceRevision": options.sha,
        "hasImages": bool(selected_images),
        "levels": levels,
        "images": selected_images,
        "smokeBuildMatrix": _smoke_build_matrix(selected_images),
        "stageMatrices": stage_matrices,
        "payloadMatrix": build_payloads.plan_payloads(_repo_root(), selected_images, RUNNERS),
        "selection": {
            "scope": options.scope,
            "target": options.target or "",
            "reason": selection_reason,
            "changedFiles": changed_files or [],
            "directImages": sorted(direct_names),
            "reverseDependencies": sorted(reverse_dependency_names),
            "githubActionsHeldImages": sorted(excluded_names),
            "noCache": options.event_name in {"schedule", "workflow_dispatch"},
        },
    }


def _github_outputs(plan: JsonMap) -> str:
    payload_matrix = plan.get("payloadMatrix", {"include": []})
    outputs = [
        f"has_payloads={'true' if payload_matrix['include'] else 'false'}",
        f"payload_matrix={json.dumps(payload_matrix, separators=(',', ':'))}",
        f"has_builds={'true' if plan['hasImages'] else 'false'}",
        f"smoke_build_matrix={json.dumps(plan['smokeBuildMatrix'], separators=(',', ':'))}",
    ]
    for index, stage in enumerate(plan["stageMatrices"]):
        build_matrix = stage["buildMatrix"]
        publish_matrix = stage["publishMatrix"]
        has_builds = bool(build_matrix["include"])
        outputs.append(f"stage_{index}_has_builds={'true' if has_builds else 'false'}")
        outputs.append(f"stage_{index}_build_matrix={json.dumps(build_matrix, separators=(',', ':'))}")
        outputs.append(f"stage_{index}_publish_matrix={json.dumps(publish_matrix, separators=(',', ':'))}")

    return "\n".join(outputs)


def _plan_summary(plan: JsonMap) -> str:
    selection = _json_map(plan.get("selection", {})) or {}
    lines = [
        "## Container build plan",
        "",
        f"- Event: `{plan.get('eventName', '')}`",
        f"- Selection: {selection.get('reason', 'unknown')}",
        f"- Cache disabled: `{'yes' if selection.get('noCache') else 'no'}`",
        f"- Architecture builds: {len(plan.get('smokeBuildMatrix', {}).get('include', []))}",
        f"- Shared payload builds: {len(plan.get('payloadMatrix', {}).get('include', []))}",
    ]
    changed_files = _string_list(selection.get("changedFiles", [])) or []
    if changed_files:
        lines.append(f"- Changed files: {len(changed_files)}")
    reverse_dependencies = _string_list(selection.get("reverseDependencies", [])) or []
    if reverse_dependencies:
        lines.append(f"- Added reverse dependencies: `{', '.join(reverse_dependencies)}`")
    held_images = _string_list(selection.get("githubActionsHeldImages", [])) or []
    if held_images:
        lines.append(f"- GitHub Actions hold (including dependent images): `{', '.join(held_images)}`")

    images = _json_list(plan.get("images", [])) or []
    if not images:
        lines.extend(["", "No container images need to be built."])
        return "\n".join(lines)

    publishing_event = plan.get("eventName") in {"push", "schedule", "workflow_dispatch"}
    release_event = publishing_event and plan.get("refName") == plan.get("defaultBranch")
    lines.extend(
        [
            "",
            "| Image | Family | Architectures | Dependency stage | Planned promotion tags |",
            "| --- | --- | --- | ---: | --- |",
        ]
    )
    for image_candidate in images:
        image = _json_map(image_candidate) or {}
        architectures = _image_architectures(image)
        version = str(image.get("version", ""))
        planned_tags = []
        if publishing_event:
            planned_tags = promotion_tags(
                event_name=str(plan.get("eventName", "")),
                ref_name=str(plan.get("refName", "")),
                default_branch=str(plan.get("defaultBranch", "")),
                sha=str(plan.get("sourceRevision", "")),
            )
        if release_event:
            planned_tags.extend(semver_tags(version))
        displayed_tags = ", ".join(unique_tags(planned_tags)) or "none (non-publishing)"
        lines.append(
            f"| `{image.get('name', '')}` | `{image.get('family', '')}` | "
            f"`{', '.join(architectures)}` | {image.get('level', 0)} | `{displayed_tags}` |"
        )

    if release_event:
        lines.extend(["", "SemVer tags and missing GitHub Releases are finalized automatically from metadata."])
    return "\n".join(lines)


def _write_json(path: Path, value: JsonMap) -> None:
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def _stage_count(images: list[JsonMap]) -> int:
    return max(1, len(_topological_levels(images)))


def _workflow_environment() -> Environment:
    return Environment(
        loader=FileSystemLoader(_repo_root() / PUBLISH_WORKFLOW_TEMPLATE_PATH.parent),
        keep_trailing_newline=True,
        trim_blocks=True,
        lstrip_blocks=True,
        variable_start_string="<<(",
        variable_end_string=")>>",
        block_start_string="[%",
        block_end_string="%]",
        autoescape=True,
        undefined=StrictUndefined,
    )


def _publish_workflow(stage_count: int) -> str:
    environment = _workflow_environment()
    template = environment.get_template(PUBLISH_WORKFLOW_TEMPLATE_PATH.name)
    return template.render(
        stages=list(range(stage_count)), single_stage=stage_count == 1, config=load_config(_repo_root())
    )


def _command_generate_workflow(args: argparse.Namespace) -> None:
    images = _load_images()
    _validate_images(images)
    stage_count = _stage_count(images)
    environment = _workflow_environment()
    config = load_config(_repo_root())
    workflows = [
        (
            Path(".github/workflows") / path.name.removesuffix(".j2"),
            environment.get_template(path.name).render(
                stages=list(range(stage_count)), single_stage=stage_count == 1, config=config
            ),
        )
        for path in sorted((_repo_root() / PUBLISH_WORKFLOW_TEMPLATE_PATH.parent).glob("*.yml.j2"))
    ]

    if args.check:
        stale_paths = [
            path
            for path, workflow in workflows
            if not (_repo_root() / path).exists() or (_repo_root() / path).read_text(encoding="utf-8") != workflow
        ]
        if stale_paths:
            _fail(f"{', '.join(str(path) for path in stale_paths)} is stale. Run generate-workflow without --check.")
        _write_stdout(f"Generated workflow is up to date with {stage_count} dependency stage(s).")
        return

    for path, workflow in workflows:
        workflow_path = _repo_root() / path
        workflow_path.parent.mkdir(parents=True, exist_ok=True)
        workflow_path.write_text(workflow, encoding="utf-8")
    _write_stdout(f"Wrote generated workflow with {stage_count} dependency stage(s).")


def _images_at_revision(revision: str) -> dict[str, JsonMap]:
    git = _tool("git")
    raw_paths = _run(
        [git, "-C", str(_repo_root()), "ls-tree", "-r", "--name-only", revision, "--", "images"],
        capture_stdout=True,
    )
    images: dict[str, JsonMap] = {}
    for raw_path in raw_paths.splitlines():
        path = Path(raw_path.strip())
        if path.name != "container.yaml" or EXCLUDED_IMAGE_DIR in path.parts:
            continue
        raw_metadata = _run(
            [git, "-C", str(_repo_root()), "show", f"{revision}:{path.as_posix()}"],
            capture_stdout=True,
        )
        candidate = yaml.safe_load(raw_metadata)
        image = _json_map(candidate)
        if image is None or not isinstance(image.get("name"), str) or not isinstance(image.get("version"), str):
            _fail(f"Historical metadata is invalid at {revision}:{path.as_posix()}.")
        images[str(image["name"])] = image
    return images


def _command_validate_versions(args: argparse.Namespace) -> None:
    before = (args.before or "").strip().lower()
    if not before or set(before) == {"0"}:
        _write_stdout("No comparison revision is available; skipped version progression validation.")
        return
    if len(before) != GIT_SHA_LENGTH or not set(before) <= LOWERCASE_HEX_DIGITS:
        _fail(f"Version comparison source must be a full lowercase Git commit SHA: {args.before}.")

    current_images = _load_images()
    _validate_images(current_images)
    previous_images = _images_at_revision(before)
    changes: list[str] = []
    for image in current_images:
        image_name = str(image["name"])
        previous = previous_images.get(image_name)
        if previous is None:
            changes.append(f"{image_name}: new image at {normalize_version(str(image['version']))}")
            continue

        previous_version = str(previous["version"])
        current_version = str(image["version"])
        if normalize_version(current_version) == normalize_version(previous_version):
            continue
        try:
            comparison = compare_semver(current_version, previous_version)
        except ValueError as error:
            _fail(str(error))
        if comparison <= 0:
            _fail(f"Image {image_name} version must move forward from {previous_version}, not {current_version}.")
        changes.append(f"{image_name}: {normalize_version(previous_version)} -> {normalize_version(current_version)}")

    if changes:
        _write_stdout("Validated version progression: " + ", ".join(changes) + ".")
    else:
        _write_stdout("No image versions changed.")


def _dependency_result_reference(
    *,
    dependency_name: str,
    dependency_image: JsonMap,
    dependency_results_dir: Path | None,
    source_revision: str,
) -> str:
    if dependency_results_dir is None:
        _fail(f"Build results are required for selected internal dependency {dependency_name}.")

    result_path = dependency_results_dir / f"{dependency_name}-build-result.json"
    if not result_path.is_file():
        _fail(f"Missing build result for selected internal dependency {dependency_name}: {result_path}.")

    result = _load_json(result_path)
    expected_image = str(dependency_image["image"])
    if result.get("imageName") != dependency_name or result.get("image") != expected_image:
        _fail(f"Build result for internal dependency {dependency_name} does not match the build plan.")
    if result.get("sourceRevision") != source_revision:
        _fail(f"Build result for internal dependency {dependency_name} comes from a different source revision.")

    digest = result.get("indexDigest")
    if not isinstance(digest, str) or not digest.startswith("sha256:") or len(digest) != SHA256_DIGEST_LENGTH:
        _fail(f"Build result for internal dependency {dependency_name} has an invalid index digest.")
    return f"{expected_image}@{digest}"


def _build_base_args(
    plan: JsonMap,
    image: JsonMap,
    context: _GitHubContext,
    dependency_results_dir: Path | None,
    *,
    use_published_dependency_fallback: bool = False,
) -> tuple[list[str], str, str]:
    build_args: list[str] = []
    effective_values: dict[str, str] = {}

    for arg_name, arg_definition in _json_map_items(_image_build_args(image)):
        arg_definition_map = _json_map(arg_definition)
        if arg_definition_map is None:
            continue
        arg_value = arg_definition_map.get("value", "")
        if not isinstance(arg_value, str) or not arg_value:
            continue

        effective_values[arg_name] = arg_value
        build_args.extend(_build_arg(arg_name, arg_value))

    for dependency in _internal_dependencies(image):
        dependency_name = dependency.get("image")
        dependency_arg = dependency.get("arg")
        if not isinstance(dependency_name, str) or not isinstance(dependency_arg, str):
            continue

        dependency_image = _optional_plan_image(plan, dependency_name)
        if dependency_image is not None and not use_published_dependency_fallback:
            dependency_ref = _dependency_result_reference(
                dependency_name=dependency_name,
                dependency_image=dependency_image,
                dependency_results_dir=dependency_results_dir,
                source_revision=str(plan.get("sourceRevision", context.sha)),
            )
        else:
            fallback = _json_map(_image_build_args(image).get(dependency_arg, {}))
            dependency_ref = fallback.get("value", "") if fallback is not None else ""

        if not isinstance(dependency_ref, str) or not dependency_ref:
            _fail(f"Missing pinned fallback value for internal dependency {dependency_name} ({dependency_arg}).")

        effective_values[dependency_arg] = dependency_ref
        build_args.extend(_build_arg(dependency_arg, dependency_ref))

    runtime_base_arg = _image_build(image).get("runtimeBaseArg")
    runtime_base = effective_values.get(str(runtime_base_arg), "")
    base_name, base_digest = _split_image_digest(runtime_base)
    if not base_name or not base_digest.startswith("sha256:"):
        _fail(f"Image {image.get('name', '<unknown>')} has no digest-pinned effective runtime base image.")

    return build_args, base_name, base_digest


def _require_checkout_revision(source_revision: str) -> None:
    checkout_revision = _run([_tool("git"), "-C", str(_repo_root()), "rev-parse", "HEAD"], capture_stdout=True).strip()
    if checkout_revision != source_revision:
        _fail(f"Build source revision {source_revision} does not match checkout HEAD {checkout_revision}.")


def _source_timestamp(source_revision: str) -> tuple[int, str]:
    if len(source_revision) != GIT_SHA_LENGTH or not set(source_revision.lower()) <= LOWERCASE_HEX_DIGITS:
        _fail(f"Build source must be a full Git commit SHA: {source_revision}.")
    raw_timestamp = _run(
        [_tool("git"), "-C", str(_repo_root()), "show", "-s", "--format=%ct", source_revision],
        capture_stdout=True,
    ).strip()
    try:
        timestamp = int(raw_timestamp)
    except ValueError:
        _fail(f"Git returned an invalid source timestamp for {source_revision}: {raw_timestamp}.")
    if timestamp <= 0:
        _fail(f"Git returned a non-positive source timestamp for {source_revision}.")
    created = dt.datetime.fromtimestamp(timestamp, tz=dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    return timestamp, created


def _local_podman_build_command(  # noqa: PLR0913 - the local image, source identity and payload are independent inputs.
    image: JsonMap,
    *,
    architecture: str,
    local_image: str,
    source_revision: str,
    source_timestamp: int,
    payload_image: str | None = None,
) -> list[str]:
    build = _image_build(image)
    build_args: list[str] = []
    if build.get("payload"):
        if payload_image is None:
            _fail(f"Image {image['name']} requires a local payload build.")
        build_args.extend(_build_arg("BUILD_PAYLOAD_IMAGE", payload_image))
    for arg_name, arg_definition in _json_map_items(_image_build_args(image)):
        definition = _json_map(arg_definition)
        if definition is not None:
            build_args.extend(_build_arg(arg_name, str(definition["value"])))

    runtime_base_arg = str(build["runtimeBaseArg"])
    runtime_definition = _json_map(_image_build_args(image).get(runtime_base_arg))
    runtime_base = str(runtime_definition["value"]) if runtime_definition is not None else ""
    base_name, base_digest = _split_image_digest(runtime_base)
    if not base_name or not base_digest.startswith("sha256:"):
        _fail(f"Image {image['name']} has no digest-pinned runtime base image.")

    labels = _oci_labels()
    created = dt.datetime.fromtimestamp(source_timestamp, tz=dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    build_args.extend(_build_arg("OCI_BASE_DIGEST", base_digest))
    build_args.extend(_build_arg("OCI_BASE_NAME", base_name))
    build_args.extend(_build_arg("OCI_CREATED", created))
    build_args.extend(_build_arg("OCI_DESCRIPTION", str(image["description"])))
    build_args.extend(
        _build_arg(
            "OCI_DOCUMENTATION",
            f"https://containers.strukturpiloten.de/images/{image['name']}/",
        )
    )
    build_args.extend(_build_arg("OCI_LICENSES", labels["OCI_LICENSES"]))
    build_args.extend(_build_arg("OCI_REVISION", source_revision))
    build_args.extend(_build_arg("OCI_SOURCE", labels["OCI_SOURCE"]))
    build_args.extend(_build_arg("OCI_TITLE", str(image["title"])))
    build_args.extend(
        _build_arg("OCI_URL", f"https://github.com/Strukturpiloten/containers/pkgs/container/{image['name']}")
    )
    build_args.extend(_build_arg("OCI_VENDOR", labels["OCI_VENDOR"]))
    build_args.extend(_build_arg("OCI_VERSION", normalize_version(str(image["version"]))))

    context_path = (_repo_root() / str(build["context"])).resolve()
    containerfile_path = (_repo_root() / str(build["containerfile"])).resolve()
    return [
        _tool("podman"),
        "build",
        "--arch",
        architecture,
        "--format",
        "oci",
        "--pull=missing" if payload_image else "--pull=always",
        "--no-cache",
        "--timestamp",
        str(source_timestamp),
        *build_args,
        "--tag",
        local_image,
        "--file",
        str(containerfile_path),
        str(context_path),
    ]


def _build_local_payload(image: JsonMap, architecture: str, source_timestamp: int, podman: str) -> str | None:
    manifest = _image_build(image).get("payload")
    if not manifest:
        return None
    try:
        record = build_payloads.load_manifest(_repo_root(), str(manifest))
    except build_payloads.PayloadError as error:
        _fail(str(error))
    payload_image = f"localhost/{record['name']}:local-{os.getpid()}-{architecture}"
    payload_build = record["build"]
    payload_arguments = {
        **payload_build.get("args", {}),
        **payload_build.get("architectureArgs", {}).get(architecture, {}),
    }
    command = [
        podman,
        "build",
        "--arch",
        architecture,
        "--format",
        "oci",
        "--pull=always",
        "--no-cache",
        "--timestamp",
        str(source_timestamp),
    ]
    for key, value in sorted(payload_arguments.items()):
        command.extend(_build_arg(key, value))
    command.extend(
        [
            "--tag",
            payload_image,
            "--file",
            str(_repo_root() / payload_build["containerfile"]),
            str(_repo_root() / payload_build["context"]),
        ]
    )
    _run(command)
    return payload_image


def _command_test_podman_image(args: argparse.Namespace) -> None:
    """Build locally, then use the same metadata-driven runtime harness as CI."""
    from scripts.runtime_tests import run as run_runtime  # noqa: PLC0415

    images = _load_images()
    _validate_images(images)
    image = next((candidate for candidate in images if candidate["name"] == args.image), None)
    if image is None or not str(image["name"]).startswith("podman-"):
        _fail(f"Unknown Podman image: {args.image}.")

    architecture = args.architecture
    if architecture not in _image_architectures(image):
        _fail(f"Image {args.image} does not support architecture {architecture}.")

    source_revision = _run([_tool("git"), "-C", str(_repo_root()), "rev-parse", "HEAD"], capture_stdout=True).strip()
    source_timestamp, _created = _source_timestamp(source_revision)
    local_image = f"localhost/{args.image}:local-{os.getpid()}"
    podman = _tool("podman")
    evidence = args.evidence or f"{args.image}-{architecture}-runtime-evidence.json"
    payload_image: str | None = None
    try:
        payload_image = _build_local_payload(image, architecture, source_timestamp, podman)
        _write_stdout(f"Building {args.image} for local linux/{architecture} testing.")
        _run(
            _local_podman_build_command(
                image,
                architecture=architecture,
                local_image=local_image,
                source_revision=source_revision,
                source_timestamp=source_timestamp,
                payload_image=payload_image,
            )
        )
        result = run_runtime(
            argparse.Namespace(
                metadata=None,
                image_name=args.image,
                image_ref=local_image,
                archive=None,
                arch=architecture,
                evidence=evidence,
                allow_privileged=True,
                skip_nested=args.skip_nested,
                sudo=False,
                no_sudo=False,
                timeout=45,
            )
        )
        if result["status"] != "passed":
            _fail(f"Runtime checks failed for {args.image}: {result.get('error', 'see evidence')}")
        _write_stdout(f"Local runtime checks passed for {args.image} ({architecture}); evidence: {evidence}.")
    finally:
        if payload_image is not None:
            subprocess.run(  # noqa: S603 - remove only the task-owned local payload image.
                [podman, "image", "rm", "--force", payload_image],
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=30,
            )
        subprocess.run(  # noqa: S603
            [podman, "image", "rm", "--force", local_image],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=30,
        )


def _command_build_arch_image(args: argparse.Namespace) -> None:
    image_name, architecture = _entry(args.entry_json, require_arch=True)
    if architecture is None:
        _fail("Architecture is required for architecture builds.")

    context = _github_context(require_token=False)
    plan = _load_json(Path(args.plan))
    image = _plan_image(plan, image_name)
    source_revision = str(plan.get("sourceRevision", ""))
    _require_checkout_revision(source_revision)
    source_timestamp, created = _source_timestamp(source_revision)
    architectures = _image_architectures(image)
    if architecture not in architectures:
        _fail(f"Image {image_name} does not support architecture {architecture}.")

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    archive_path = output_dir / f"{image_name}-{architecture}.tar"
    local_image = f"localhost/{image_name}:{context.run_id}-{context.run_attempt}-{architecture}"
    dependency_results_dir = Path(args.dependency_results_dir) if args.dependency_results_dir else None
    build_args, base_name, base_digest = _build_base_args(
        plan,
        image,
        context,
        dependency_results_dir,
        use_published_dependency_fallback=args.use_published_dependency_fallback,
    )
    payload_manifest = _image_build(image).get("payload")
    if payload_manifest:
        if not args.payload_dir:
            _fail(f"Image {image_name} requires same-run payload artifacts.")
        try:
            payload_image = build_payloads.import_payload(
                _repo_root(), str(payload_manifest), architecture, source_revision, Path(args.payload_dir)
            )
        except build_payloads.PayloadError as error:
            _fail(str(error))
        build_args.extend(_build_arg("BUILD_PAYLOAD_IMAGE", payload_image))
    oci_labels = _oci_labels()

    command = [
        _tool("sudo"),
        _tool("buildah"),
        "bud",
        "--arch",
        architecture,
        "--format",
        "oci",
        "--pull-always=false" if payload_manifest else "--pull-always",
        "--timestamp",
        str(source_timestamp),
    ]
    if context.event_name in {"schedule", "workflow_dispatch"}:
        command.append("--no-cache")

    build = _image_build(image)
    command.extend(build_args)
    command.extend(_build_arg("OCI_BASE_DIGEST", base_digest))
    command.extend(_build_arg("OCI_BASE_NAME", base_name))
    command.extend(_build_arg("OCI_CREATED", created))
    command.extend(_build_arg("OCI_DESCRIPTION", str(image["description"])))
    command.extend(
        _build_arg(
            "OCI_DOCUMENTATION",
            f"https://containers.strukturpiloten.de/images/{image_name}/",
        )
    )
    command.extend(_build_arg("OCI_LICENSES", oci_labels["OCI_LICENSES"]))
    command.extend(_build_arg("OCI_REVISION", source_revision))
    command.extend(_build_arg("OCI_SOURCE", oci_labels["OCI_SOURCE"]))
    command.extend(_build_arg("OCI_TITLE", str(image["title"])))
    command.extend(_build_arg("OCI_URL", f"{context.server_url}/{context.repository}/pkgs/container/{image_name}"))
    command.extend(_build_arg("OCI_VENDOR", oci_labels["OCI_VENDOR"]))
    command.extend(_build_arg("OCI_VERSION", str(image["version"])))
    command.extend(["--tag", local_image, "--file", str(build["containerfile"]), str(build["context"])])

    _write_stdout(f"Building {image_name} for {architecture}.")
    _run(command)
    _run([_tool("sudo"), _tool("buildah"), "push", "--format", "oci", local_image, f"oci-archive:{archive_path}"])
    _write_github_outputs({"image_name": image_name, "arch": architecture, "archive_path": str(archive_path)})


def _architecture_digests(raw_manifest: str, architectures: Sequence[str]) -> dict[str, str]:
    manifest = json.loads(raw_manifest)
    manifest_map = _json_map(manifest)
    manifests = _json_list(manifest_map.get("manifests")) if manifest_map is not None else None
    if manifests is None:
        _fail("Published image manifest does not contain an OCI manifest list.")

    digests: dict[str, str] = {}
    for architecture in architectures:
        for entry_candidate in manifests:
            entry = _json_map(entry_candidate)
            if entry is None:
                continue
            platform = _json_map(entry.get("platform", {}))
            digest = entry.get("digest")
            if (
                platform is not None
                and platform.get("os") == "linux"
                and platform.get("architecture") == architecture
                and isinstance(digest, str)
                and digest
            ):
                digests[architecture] = digest
                break
        if architecture not in digests:
            _fail(f"Published manifest does not contain a linux/{architecture} digest.")
    return digests


def _component_inputs(image: JsonMap) -> dict[str, Any]:
    """Capture consumer and payload inputs alongside published digest evidence."""
    build = _image_build(image)
    specifications = _json_map(build.get("args"))
    if specifications is None:
        _fail(f"Image {image['name']} has invalid build arguments.")
    inputs: dict[str, Any] = {}
    for name, candidate in _json_map_items(specifications):
        specification = _json_map(candidate)
        if specification is None or not isinstance(specification.get("value"), str):
            _fail(f"Image {image['name']} has an invalid value for {name}.")
        inputs[name] = specification["value"]

    manifest = build.get("payload")
    if manifest is not None:
        if not isinstance(manifest, str):
            _fail(f"Image {image['name']} has an invalid payload manifest path.")
        try:
            record = build_payloads.load_manifest(_repo_root(), manifest)
            manifest_sha256 = build_payloads.sha256(build_payloads.repository_path(_repo_root(), manifest))
        except build_payloads.PayloadError as error:
            _fail(str(error))
        payload_build = record["build"]
        architectures = _image_architectures(image)
        if set(architectures) - set(payload_build["architectures"]):
            _fail(f"Payload {record['name']} does not support every architecture of {image['name']}.")
        architecture_args = payload_build.get("architectureArgs", {})
        inputs["payload"] = {
            "name": record["name"],
            "manifest": manifest,
            "manifestSha256": manifest_sha256,
            "args": dict(payload_build.get("args", {})),
            "architectureArgs": {
                architecture: dict(architecture_args.get(architecture, {})) for architecture in architectures
            },
            "provenance": record["provenance"],
        }
    return inputs


def _require_payload_publication_source(plan: JsonMap, image: JsonMap, revision: str) -> None:
    """Bind payload provenance to the same checked-out revision used by builds."""
    if _image_build(image).get("payload") is None:
        return
    if plan.get("sourceRevision") != revision:
        _fail("Payload publication plan source does not match the workflow revision.")
    _require_checkout_revision(revision)


def _write_build_result(output_dir: Path, result: _BuildResult) -> Path:
    build_result = output_dir / f"{result.image_name}-build-result.json"
    _write_json(
        build_result,
        {
            "imageName": result.image_name,
            "image": result.image_ref,
            "version": result.version,
            "sourceRevision": result.source_revision,
            "indexDigest": result.index_digest,
            "architectureDigests": result.architecture_digests,
            "componentInputs": result.component_inputs,
            "tags": list(result.tags),
            "rebuilt": True,
            "buildSucceededAt": dt.datetime.now(dt.UTC).isoformat(),
            "runId": result.run_id,
            "runAttempt": result.run_attempt,
        },
    )
    return build_result


def _annotate_oci_layout(layout_dir: Path, annotations: dict[str, str]) -> None:
    """Stamp the multiarch index in a local OCI layout before its registry copy."""
    layout_index_path = layout_dir / "index.json"
    layout_index = _load_json(layout_index_path)
    descriptors = _json_list(layout_index.get("manifests"))
    if descriptors is None or len(descriptors) != 1:
        _fail(f"OCI layout {layout_dir} must contain exactly one publication index.")
    descriptor = _json_map(descriptors[0])
    if descriptor is None or descriptor.get("mediaType") != "application/vnd.oci.image.index.v1+json":
        _fail(f"OCI layout {layout_dir} does not contain an OCI image index.")
    digest = descriptor.get("digest")
    if not isinstance(digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        _fail(f"OCI layout {layout_dir} has an invalid index digest.")
    blob_dir = layout_dir / "blobs" / "sha256"
    index_path = blob_dir / digest.removeprefix("sha256:")
    index = _load_json(index_path)
    if _json_list(index.get("manifests")) is None:
        _fail(f"OCI layout {layout_dir} has no multiarch index entries.")
    recorded = _json_map(index.get("annotations")) or {}
    index["annotations"] = {**recorded, **annotations}
    content = json.dumps(index, separators=(",", ":"), ensure_ascii=False).encode()
    new_digest = hashlib.sha256(content).hexdigest()
    (blob_dir / new_digest).write_bytes(content)
    descriptor["digest"] = f"sha256:{new_digest}"
    descriptor["size"] = len(content)
    _write_json(layout_index_path, layout_index)


def _publication_metadata_annotations(image: JsonMap, image_name: str) -> dict[str, str]:
    """Add package-page description and portable metadata to the multiarch index."""
    documentation_url = f"https://containers.strukturpiloten.de/images/{image_name}/"
    suffix = f" Documentation: {documentation_url}"
    available = GHCR_DESCRIPTION_LIMIT - len(suffix)
    if available < 1:
        _fail(f"Documentation URL for {image_name} leaves no room for a package description.")
    description = str(image["description"])[:available].rstrip() + suffix
    labels = _oci_labels()
    return {
        "org.opencontainers.image.description": description,
        "org.opencontainers.image.documentation": documentation_url,
        "org.opencontainers.image.source": labels["OCI_SOURCE"],
        "org.opencontainers.image.licenses": labels["OCI_LICENSES"],
    }


def _oci_layout_index_raw(layout_dir: Path) -> str:
    """Read and verify the annotated multiarch index in a local OCI layout."""
    layout = _load_json(layout_dir / "index.json")
    descriptors = _json_list(layout.get("manifests"))
    if descriptors is None or len(descriptors) != 1:
        _fail(f"OCI layout {layout_dir} must contain exactly one index descriptor.")
    descriptor = _json_map(descriptors[0])
    digest = descriptor.get("digest") if descriptor is not None else None
    if not isinstance(digest, str) or re.fullmatch(r"sha256:[0-9a-f]{64}", digest) is None:
        _fail(f"OCI layout {layout_dir} has an invalid index digest.")
    raw = (layout_dir / "blobs" / "sha256" / digest.removeprefix("sha256:")).read_bytes()
    if hashlib.sha256(raw).hexdigest() != digest.removeprefix("sha256:"):
        _fail(f"OCI layout {layout_dir} index failed digest verification.")
    return raw.decode("utf-8")


def _reusable_immutable_publication(
    command_prefix: Sequence[str],
    image_ref: str,
    source_revision: str,
    architecture_digests: dict[str, str],
    context: _GitHubContext,
) -> tuple[str, PublicationIdentity, str, str] | None:
    """Reuse a prior same-run publication only when its immutable image contents match."""
    if context.event_name != "push":
        return None
    immutable_reference = f"{image_ref}:sha-{source_revision}"
    digest = _remote_digest(command_prefix, immutable_reference)
    if digest is None:
        return None
    reference = f"{image_ref}@{digest}"
    annotations = _registry_annotations(command_prefix, reference)
    identity = _publication_identity(annotations, reference)
    execution = PublicationIdentity.from_values(context.run_id, context.run_attempt)
    if (
        identity.run_id != execution.run_id
        or identity.run_attempt > execution.run_attempt
        or annotations.get(REVISION_ANNOTATION) != source_revision
    ):
        _fail(f"Immutable registry tag {immutable_reference} belongs to another publication.")
    canonical = canonical_build_tag(
        sha=source_revision, run_id=str(identity.run_id), run_attempt=str(identity.run_attempt)
    )
    if _remote_digest(command_prefix, f"{image_ref}:{canonical}") != digest:
        _fail(f"Immutable registry tag {immutable_reference} has no matching canonical publication.")
    raw_manifest = _run_external([*command_prefix, "inspect", "--raw", f"docker://{reference}"], capture_stdout=True)
    existing_architectures = _architecture_digests(raw_manifest, list(architecture_digests))
    if existing_architectures != architecture_digests:
        _fail(f"Immutable registry tag {immutable_reference} has different architecture contents.")
    return digest, identity, canonical, raw_manifest


def _command_publish_image(args: argparse.Namespace) -> None:  # noqa: PLR0915
    image_name, _architecture = _entry(args.entry_json, require_arch=False)
    context = _github_context(require_token=True)
    if context.token is None:
        _fail("GITHUB_TOKEN is required to publish images.")

    plan = _load_json(Path(args.plan))
    image = _plan_image(plan, image_name)
    _require_payload_publication_source(plan, image, context.sha)
    architectures = _image_architectures(image)
    archives_dir = Path(args.archives_dir)
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    image_ref = str(image["image"])
    try:
        canonical_tag = canonical_build_tag(sha=context.sha, run_id=context.run_id, run_attempt=context.run_attempt)
    except ValueError as error:
        _fail(str(error))
    tags = unique_tags(
        [
            canonical_tag,
            *promotion_tags(
                event_name=context.event_name,
                ref_name=context.ref_name,
                default_branch=args.default_branch,
                sha=context.sha,
            ),
        ]
    )
    manifest_name = f"{image_name}-{context.run_id}-{context.run_attempt}"
    sudo = _tool("sudo")
    podman = _tool("podman")
    skopeo = _tool("skopeo")

    _run([sudo, podman, "manifest", "create", manifest_name])
    try:
        for architecture in architectures:
            archive_path = archives_dir / f"{image_name}-{architecture}.tar"
            local_image = f"localhost/{image_name}:{context.run_id}-{context.run_attempt}-{architecture}"
            if not archive_path.is_file():
                _fail(f"Missing OCI archive for {image_name} {architecture}: {archive_path}")
            _run([sudo, skopeo, "copy", f"oci-archive:{archive_path}", f"containers-storage:{local_image}"])
            _run(
                [
                    sudo,
                    podman,
                    "manifest",
                    "add",
                    "--arch",
                    architecture,
                    manifest_name,
                    f"containers-storage:{local_image}",
                ]
            )

        layout_dir = output_dir / f"{image_name}-oci-layout"
        _run_external(
            [
                sudo,
                podman,
                "manifest",
                "push",
                "--all",
                "--format",
                "oci",
                manifest_name,
                f"oci:{layout_dir}:publication",
            ]
        )
        _run([sudo, "chown", "-R", f"{os.getuid()}:{os.getgid()}", str(layout_dir)])
        _annotate_oci_layout(
            layout_dir,
            {
                RUN_ID_ANNOTATION: context.run_id,
                RUN_ATTEMPT_ANNOTATION: context.run_attempt,
                REVISION_ANNOTATION: context.sha,
                **_publication_metadata_annotations(image, image_name),
            },
        )
        local_architecture_digests = _architecture_digests(_oci_layout_index_raw(layout_dir), architectures)
        command_prefix = [sudo, skopeo]
        reuse = _reusable_immutable_publication(
            command_prefix, image_ref, context.sha, local_architecture_digests, context
        )
        if reuse is None:
            _run_external(
                [
                    sudo,
                    skopeo,
                    "copy",
                    "--all",
                    "--format",
                    "oci",
                    "--preserve-digests",
                    f"oci:{layout_dir}:publication",
                    f"docker://{image_ref}:{canonical_tag}",
                ]
            )
            raw_manifest = _run_external(
                [sudo, skopeo, "inspect", "--raw", f"docker://{image_ref}:{canonical_tag}"],
                capture_stdout=True,
            )
            index_digest = _remote_digest(command_prefix, f"{image_ref}:{canonical_tag}")
            if index_digest is None:
                _fail(f"Canonical registry tag {image_ref}:{canonical_tag} is unavailable.")
            source_identity = PublicationIdentity.from_values(context.run_id, context.run_attempt)
        else:
            index_digest, source_identity, canonical_tag, raw_manifest = reuse
            tags = unique_tags([canonical_tag, *tags[1:]])
            _write_stdout(f"Reused immutable publication {image_ref}@{index_digest} from {source_identity}.")
        (output_dir / f"{image_name}-index.json").write_text(raw_manifest, encoding="utf-8")
        architecture_digests = _architecture_digests(raw_manifest, architectures)
        if architecture_digests != local_architecture_digests:
            _fail(f"Published image {image_ref}@{index_digest} does not match built architecture contents.")
        source_identity = _validate_publication_source(
            command_prefix, image_ref, index_digest, context, expected_identity=source_identity
        )

        syft = _tool("syft")
        _run_external(
            [syft, "login", "ghcr.io", "--username", context.actor, "--password-stdin"],
            input_text=context.token,
        )
        for architecture, digest in architecture_digests.items():
            _run_external(
                [
                    syft,
                    "scan",
                    "--from",
                    "registry",
                    f"{image_ref}@{digest}",
                    "-o",
                    f"spdx-json={output_dir}/sbom-{image_name}-{architecture}.spdx.json",
                ],
            )

        _run([_tool("cosign"), "sign", "--yes", "--recursive", f"{image_ref}@{index_digest}"])
        build_result = _write_build_result(
            output_dir,
            _BuildResult(
                image_name=image_name,
                image_ref=image_ref,
                version=normalize_version(str(image["version"])),
                source_revision=str(plan.get("sourceRevision", context.sha)),
                index_digest=index_digest,
                architecture_digests=architecture_digests,
                component_inputs=_component_inputs(image),
                tags=tags,
                run_id=str(source_identity.run_id),
                run_attempt=str(source_identity.run_attempt),
            ),
        )
        _write_github_outputs(
            {
                "image_name": image_name,
                "image": image_ref,
                "version": str(image["version"]),
                "index_digest": index_digest,
                "canonical_tag": canonical_tag,
                "amd64_digest": architecture_digests.get("amd64", ""),
                "arm64_digest": architecture_digests.get("arm64", ""),
                "build_result": str(build_result),
                "sbom_amd64": str(output_dir / f"sbom-{image_name}-amd64.spdx.json"),
                "sbom_arm64": str(output_dir / f"sbom-{image_name}-arm64.spdx.json"),
            },
        )
    finally:
        subprocess.run([sudo, podman, "manifest", "rm", manifest_name], check=False)  # noqa: S603


def _remote_digest(command_prefix: Sequence[str], reference: str) -> str | None:
    command = [*command_prefix, "inspect", "--format", "{{.Digest}}", f"docker://{reference}"]
    missing_markers = ("manifest unknown", "name unknown", "not found")
    for attempt in range(1, EXTERNAL_COMMAND_ATTEMPTS + 1):
        result = subprocess.run(command, capture_output=True, check=False, text=True)  # noqa: S603
        if result.returncode == 0:
            digest = result.stdout.strip()
            if digest.startswith("sha256:") and len(digest) == SHA256_DIGEST_LENGTH:
                return digest
            _fail(f"Registry returned an invalid digest for {reference}.")

        if any(marker in result.stderr.lower() for marker in missing_markers):
            return None
        if result.stderr:
            _write_stderr(result.stderr.rstrip())
        if attempt < EXTERNAL_COMMAND_ATTEMPTS:
            _write_stderr(
                f"Registry inspection attempt {attempt}/{EXTERNAL_COMMAND_ATTEMPTS} failed; "
                f"retrying in {EXTERNAL_COMMAND_RETRY_DELAY_SECONDS} seconds: {reference}"
            )
            time.sleep(EXTERNAL_COMMAND_RETRY_DELAY_SECONDS)
            continue

        _fail(f"Could not inspect registry reference {reference} after {EXTERNAL_COMMAND_ATTEMPTS} attempts.")

    raise AssertionError


def _github_api_root(context: _GitHubContext) -> str:
    return "https://api.github.com" if context.server_url == "https://github.com" else f"{context.server_url}/api/v3"


def _release_tag(image_name: str, version: str) -> str:
    return f"{image_name}/v{normalize_version(version)}"


def _github_release(context: _GitHubContext, image_name: str, version: str) -> JsonMap | None:
    if not context.token:
        _fail("GITHUB_TOKEN is required to inspect automatic releases.")
    release_tag = _release_tag(image_name, version)
    encoded_tag = urllib.parse.quote(release_tag, safe="")
    request = urllib.request.Request(  # noqa: S310
        f"{_github_api_root(context)}/repos/{context.repository}/releases/tags/{encoded_tag}",
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {context.token}",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310
            if response.status != http.HTTPStatus.OK:
                _fail(f"GitHub release lookup failed for {release_tag}: HTTP {response.status}.")
            release = _json_map(json.load(response))
            if release is None:
                _fail(f"GitHub returned an invalid release for {release_tag}.")
            return release
    except urllib.error.HTTPError as error:
        if error.code == http.HTTPStatus.NOT_FOUND:
            return None
        _fail(f"GitHub release lookup failed for {release_tag}: HTTP {error.code}.")
    except urllib.error.URLError as error:
        _fail(f"GitHub release lookup failed for {release_tag}: {error.reason}.")


def _create_github_release(
    context: _GitHubContext,
    *,
    image_name: str,
    version: str,
    source_revision: str,
) -> JsonMap:
    if not context.token:
        _fail("GITHUB_TOKEN is required to create automatic releases.")
    release_tag = _release_tag(image_name, version)
    payload = json.dumps(
        {
            "tag_name": release_tag,
            "target_commitish": source_revision,
            "name": release_tag,
            "generate_release_notes": True,
            "prerelease": "-" in normalize_version(version),
            "make_latest": "false",
        }
    ).encode()
    request = urllib.request.Request(  # noqa: S310
        f"{_github_api_root(context)}/repos/{context.repository}/releases",
        data=payload,
        method="POST",
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {context.token}",
            "Content-Type": "application/json",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310
            if response.status != http.HTTPStatus.CREATED:
                _fail(f"GitHub release creation failed for {release_tag}: HTTP {response.status}.")
            release = _json_map(json.load(response))
            if release is None:
                _fail(f"GitHub returned an invalid release for {release_tag}.")
            return release
    except urllib.error.HTTPError as error:
        _fail(f"GitHub release creation failed for {release_tag}: HTTP {error.code}.")
    except urllib.error.URLError as error:
        _fail(f"GitHub release creation failed for {release_tag}: {error.reason}.")


def _registry_labels(command_prefix: Sequence[str], reference: str) -> JsonMap:
    raw = _run_external(
        [*command_prefix, "inspect", "--config", f"docker://{reference}"],
        capture_stdout=True,
    )
    try:
        image_config = _json_map(json.loads(raw))
    except json.JSONDecodeError:
        image_config = None
    config = _json_map(image_config.get("config")) if image_config is not None else None
    labels = _json_map(config.get("Labels")) if config is not None else None
    if labels is None:
        _fail(f"Registry image {reference} has no OCI labels.")
    return labels


def _registry_annotations(command_prefix: Sequence[str], reference: str) -> JsonMap:
    raw = _run_external([*command_prefix, "inspect", "--raw", f"docker://{reference}"], capture_stdout=True)
    try:
        manifest = _json_map(json.loads(raw))
    except json.JSONDecodeError:
        manifest = None
    if manifest is None:
        _fail(f"Registry returned an invalid OCI index for {reference}.")
    annotations = _json_map(manifest.get("annotations"))
    return annotations if annotations is not None else {}


def _publication_identity(annotations: JsonMap, reference: str) -> PublicationIdentity:
    try:
        return PublicationIdentity.from_annotations(annotations)
    except ValueError as error:
        _fail(f"Cannot establish publication freshness for {reference}: {error}")


def _validate_publication_source(
    command_prefix: Sequence[str],
    image_ref: str,
    digest: str,
    context: _GitHubContext,
    *,
    expected_identity: PublicationIdentity | None = None,
) -> PublicationIdentity:
    annotations = _registry_annotations(command_prefix, f"{image_ref}@{digest}")
    identity = _publication_identity(annotations, f"{image_ref}@{digest}")
    execution = PublicationIdentity.from_values(context.run_id, context.run_attempt)
    expected = expected_identity or execution
    if expected.run_id != execution.run_id or expected.run_attempt > execution.run_attempt:
        _fail(f"Publication identity {expected} does not belong to this workflow execution {execution}.")
    if identity != expected:
        _fail(f"Publication identity {identity} does not belong to workflow run {expected}.")
    if annotations.get(REVISION_ANNOTATION) != context.sha:
        _fail(f"Publication source {image_ref}@{digest} does not match workflow revision {context.sha}.")
    canonical = canonical_build_tag(sha=context.sha, run_id=str(expected.run_id), run_attempt=str(expected.run_attempt))
    if _remote_digest(command_prefix, f"{image_ref}:{canonical}") != digest:
        _fail(f"Canonical registry tag {image_ref}:{canonical} does not point to {digest}.")
    return identity


def _preflight_promotion(  # noqa: PLR0913
    command_prefix: Sequence[str],
    image_ref: str,
    digest: str,
    *,
    tags: Sequence[str],
    identity: PublicationIdentity,
    source_revision: str,
    immutable_tag: str | None = None,
) -> dict[str, str | None]:
    """Inspect every target before making any maintained alias changes."""
    existing: dict[str, str | None] = {}
    for tag in tags:
        target = f"{image_ref}:{tag}"
        current_digest = _remote_digest(command_prefix, target)
        existing[tag] = current_digest
        if current_digest is None or current_digest == digest:
            continue
        if tag == immutable_tag:
            _fail(f"Refusing to overwrite immutable registry tag {target} ({current_digest}).")
        annotations = _registry_annotations(command_prefix, target)
        if RUN_ID_ANNOTATION not in annotations and RUN_ATTEMPT_ANNOTATION not in annotations:
            labels = _registry_labels(command_prefix, target)
            previous_revision = labels.get("org.opencontainers.image.revision")
            if not isinstance(previous_revision, str) or not _git_is_strict_ancestor(
                previous_revision, source_revision
            ):
                _fail(
                    f"Cannot establish publication freshness for legacy registry tag {target}; "
                    "its source revision must be a strict ancestor."
                )
            continue
        current_identity = _publication_identity(annotations, target)
        try:
            require_fresh_promotion(candidate=identity, existing=current_identity, same_digest=False)
        except ValueError as error:
            _fail(f"Refusing stale promotion of {target}: {error}")
    return existing


def _git_is_strict_ancestor(earlier: str, later: str) -> bool:
    if earlier == later or not re.fullmatch(r"[0-9a-f]{40}", earlier):
        return False
    result = subprocess.run(  # noqa: S603
        [_tool("git"), "-C", str(_repo_root()), "merge-base", "--is-ancestor", earlier, later],
        capture_output=True,
        check=False,
        text=True,
    )
    return result.returncode == 0


def _command_promote_image(args: argparse.Namespace) -> None:  # noqa: C901, PLR0912
    context = _github_context(require_token=False)
    digest = args.digest
    if not digest.startswith("sha256:") or len(digest) != SHA256_DIGEST_LENGTH:
        _fail(f"Invalid image index digest: {digest}.")

    tags = promotion_tags(
        event_name=context.event_name,
        ref_name=context.ref_name,
        default_branch=args.default_branch,
        sha=context.sha,
    )
    command_prefix = [_tool("sudo"), _tool("skopeo")]
    immutable_tag = f"sha-{context.sha}" if context.event_name == "push" else None
    build_result = _load_json(Path(args.build_result)) if args.build_result else None
    expected_identity = None
    if build_result is not None:
        try:
            expected_identity = PublicationIdentity.from_values(
                str(build_result.get("runId", "")), str(build_result.get("runAttempt", ""))
            )
        except ValueError as error:
            _fail(f"Build result has an invalid publication identity: {error}")
    identity = _validate_publication_source(
        command_prefix, args.image, digest, context, expected_identity=expected_identity
    )
    if build_result is not None and (
        build_result.get("image") != args.image
        or build_result.get("indexDigest") != digest
        or build_result.get("sourceRevision") != context.sha
        or build_result.get("runId") != str(identity.run_id)
        or build_result.get("runAttempt") != str(identity.run_attempt)
    ):
        _fail(f"Build result does not match publication identity for {args.image}.")
    recorded_publication_time = build_result.get("publishedAt") if build_result is not None else None
    if recorded_publication_time is not None:
        if not isinstance(recorded_publication_time, str):
            _fail("Build result has an invalid publishedAt timestamp.")
        try:
            parsed_publication_time = dt.datetime.fromisoformat(recorded_publication_time)
        except ValueError:
            _fail("Build result has an invalid publishedAt timestamp.")
        if parsed_publication_time.tzinfo is None:
            _fail("Build result publishedAt timestamp must include a timezone.")
    existing = _preflight_promotion(
        command_prefix,
        args.image,
        digest,
        tags=tags,
        identity=identity,
        source_revision=context.sha,
        immutable_tag=immutable_tag,
    )

    promoted_maintained = False
    for tag in tags:
        target = f"{args.image}:{tag}"
        existing_digest = existing[tag]
        if existing_digest == digest:
            _write_stdout(f"Registry tag {target} already points to {digest}.")
            continue

        _run_external(
            [
                *command_prefix,
                "copy",
                "--all",
                "--format",
                "oci",
                "--preserve-digests",
                f"docker://{args.image}@{digest}",
                f"docker://{target}",
            ]
        )
        _write_stdout(f"Promoted {target} to {digest}.")
        if tag != immutable_tag:
            promoted_maintained = True

    if promoted_maintained:
        for tag in tags:
            if tag != immutable_tag and _remote_digest(command_prefix, f"{args.image}:{tag}") != digest:
                _fail(f"Maintained registry tag {args.image}:{tag} did not resolve to {digest} after promotion.")

    if args.build_result and build_result is not None:
        build_result_path = Path(args.build_result)
        recorded_tags = _string_list(build_result.get("tags", [])) or []
        build_result["tags"] = unique_tags([*recorded_tags, *tags])
        if promoted_maintained and recorded_publication_time is None:
            build_result["publishedAt"] = dt.datetime.now(dt.UTC).isoformat()
        _write_json(build_result_path, build_result)
    _write_github_outputs({"promoted_tags": ",".join(tags)})


def _command_rollback_image(args: argparse.Namespace) -> None:
    """Explicit, compare-and-swap override for an operator-controlled rollback."""
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,127}", args.tag) or args.tag.startswith(("sha-", "run-")):
        _fail(f"Rollback target must be a maintained registry tag: {args.tag}.")
    for value in (args.digest, args.expected_current_digest):
        if not value.startswith("sha256:") or len(value) != SHA256_DIGEST_LENGTH:
            _fail(f"Invalid image index digest: {value}.")
    if not args.reason.strip():
        _fail("A rollback reason is required.")
    command_prefix = [_tool("skopeo")]
    source = f"{args.image}@{args.digest}"
    target = f"{args.image}:{args.tag}"
    if _remote_digest(command_prefix, source) != args.digest:
        _fail(f"Rollback source {source} is unavailable.")
    current = _remote_digest(command_prefix, target)
    if current != args.expected_current_digest:
        _fail(f"Rollback target {target} changed: expected {args.expected_current_digest}, found {current}.")
    if current == args.digest:
        _write_stdout(f"Rollback target {target} already points to {args.digest}.")
        return
    _run_external(
        [
            *command_prefix,
            "copy",
            "--all",
            "--format",
            "oci",
            "--preserve-digests",
            f"docker://{source}",
            f"docker://{target}",
        ]
    )
    _write_stdout(f"Rolled back {target} to {args.digest}. Reason: {args.reason}")


def _command_validate(_args: argparse.Namespace) -> None:
    images = _load_images()
    _validate_images(images)
    _write_stdout(f"Validated {len(images)} image metadata file(s).")


def _release_metadata(image_name: str) -> tuple[JsonMap, str, list[str]]:
    images = _load_images()
    _validate_images(images)
    image = next((candidate for candidate in images if candidate.get("name") == image_name), None)
    if image is None:
        _fail(f"Image {image_name} not found in repository metadata.")

    version = normalize_version(str(image["version"]))
    try:
        release_tags = semver_tags(version)
    except ValueError as error:
        _fail(str(error))
    return image, version, release_tags


def _git_tag_revision(tag: str) -> str | None:
    command = [_tool("git"), "-C", str(_repo_root()), "rev-list", "-n", "1", f"refs/tags/{tag}"]
    result = subprocess.run(command, capture_output=True, check=False, text=True)  # noqa: S603
    if result.returncode != 0:
        return None
    revision = result.stdout.strip()
    return revision or None


def _validated_release_build_result(
    path: Path,
    *,
    context: _GitHubContext,
    image_name: str,
    image_ref: str,
    version: str,
) -> tuple[JsonMap, str, str]:
    build_result = _load_json(path)
    source_revision = build_result.get("sourceRevision")
    index_digest = build_result.get("indexDigest")
    if build_result.get("imageName") != image_name or build_result.get("image") != image_ref:
        _fail(f"Build result does not match release image {image_name} ({image_ref}).")
    if build_result.get("version") != version:
        _fail(f"Build result for {image_name} does not match metadata version {version}.")
    if source_revision != context.sha:
        _fail(f"Build result for {image_name} does not match workflow revision {context.sha}.")
    try:
        published_identity = PublicationIdentity.from_values(
            str(build_result.get("runId", "")), str(build_result.get("runAttempt", ""))
        )
        execution_identity = PublicationIdentity.from_values(context.run_id, context.run_attempt)
    except ValueError:
        _fail(f"Build result for {image_name} has an invalid run identity.")
    if (
        published_identity.run_id != execution_identity.run_id
        or published_identity.run_attempt > execution_identity.run_attempt
    ):
        _fail(f"Build result for {image_name} does not match workflow run identity.")
    if (
        not isinstance(index_digest, str)
        or not index_digest.startswith("sha256:")
        or len(index_digest) != SHA256_DIGEST_LENGTH
    ):
        _fail(f"Build result for {image_name} has an invalid index digest.")
    return build_result, str(source_revision), index_digest


def _inspect_release_source(skopeo: str, image_ref: str, index_digest: str) -> JsonMap:
    source_reference = f"{image_ref}@{index_digest}"
    return {"Digest": index_digest, "Labels": _registry_labels([skopeo], source_reference)}


def _ensure_release_record(
    context: _GitHubContext,
    candidate: _ReleaseCandidate,
    command_prefix: Sequence[str],
) -> str | None:
    release_tag = _release_tag(candidate.image_name, candidate.version)
    release = _github_release(context, candidate.image_name, candidate.version)
    exact_reference = f"{candidate.image_ref}:{candidate.tags[0]}"
    existing_exact_digest = _remote_digest(command_prefix, exact_reference)
    if release is None:
        tag_revision = _git_tag_revision(release_tag)
        if tag_revision is not None and tag_revision != candidate.source_revision:
            _fail(f"Git tag {release_tag} already points to {tag_revision}, not {candidate.source_revision}.")
        if existing_exact_digest is not None and existing_exact_digest != candidate.index_digest:
            _fail(f"Refusing to claim existing registry tag {exact_reference} ({existing_exact_digest}).")
        _create_github_release(
            context,
            image_name=candidate.image_name,
            version=candidate.version,
            source_revision=candidate.source_revision,
        )
        _write_stdout(f"Created automatic GitHub Release {release_tag}.")
    else:
        _write_stdout(f"GitHub Release {release_tag} already exists.")
    return existing_exact_digest


def _promote_release_tags(
    command_prefix: Sequence[str],
    candidate: _ReleaseCandidate,
    existing: dict[str, str | None],
) -> None:
    for tag in candidate.tags:
        target = f"{candidate.image_ref}:{tag}"
        existing_digest = existing[tag]
        if existing_digest == candidate.index_digest:
            _write_stdout(f"Maintained tag {target} already points to {candidate.index_digest}.")
            continue
        _run_external(
            [
                *command_prefix,
                "copy",
                "--all",
                "--format",
                "oci",
                "--preserve-digests",
                f"docker://{candidate.image_ref}@{candidate.index_digest}",
                f"docker://{target}",
            ]
        )
        _write_stdout(f"Promoted maintained tag {target} to {candidate.index_digest}.")


def _command_finalize_release(args: argparse.Namespace) -> None:
    image_name = args.image
    image, version, release_tags = _release_metadata(image_name)
    context = _github_context(require_token=True)
    if context.ref_name != args.default_branch:
        _fail(f"Automatic releases must run from {args.default_branch}, not {context.ref_name}.")

    build_result_path = Path(args.build_result)
    image_ref = str(image["image"])
    build_result, source_revision, index_digest = _validated_release_build_result(
        build_result_path,
        context=context,
        image_name=image_name,
        image_ref=image_ref,
        version=version,
    )
    skopeo = _tool("skopeo")
    source_reference = f"{image_ref}@{index_digest}"
    index_digest = _validate_release_inspection(
        _inspect_release_source(skopeo, image_ref, index_digest),
        source_reference=source_reference,
        source_revision=source_revision,
        version=version,
    )
    published_identity = PublicationIdentity.from_values(str(build_result["runId"]), str(build_result["runAttempt"]))
    identity = _validate_publication_source(
        [skopeo], image_ref, index_digest, context, expected_identity=published_identity
    )
    if build_result.get("runId") != str(identity.run_id) or build_result.get("runAttempt") != str(identity.run_attempt):
        _fail(f"Build result for {image_name} does not match immutable image identity.")
    candidate = _ReleaseCandidate(
        image_name=image_name,
        image_ref=image_ref,
        version=version,
        source_revision=source_revision,
        index_digest=index_digest,
        tags=release_tags,
    )
    command_prefix = [skopeo]
    existing = _preflight_promotion(
        command_prefix,
        image_ref,
        index_digest,
        tags=release_tags,
        identity=identity,
        source_revision=source_revision,
    )
    existing_exact_digest = _ensure_release_record(context, candidate, command_prefix)
    if existing_exact_digest != existing[release_tags[0]]:
        _fail(f"Registry tag {image_ref}:{release_tags[0]} changed during release preparation.")
    _promote_release_tags(command_prefix, candidate, existing)

    release_tag = _release_tag(image_name, version)
    recorded_tags = _string_list(build_result.get("tags", [])) or []
    build_result["tags"] = unique_tags([*recorded_tags, *release_tags])
    build_result["releaseTag"] = release_tag
    _write_json(build_result_path, build_result)
    _write_github_outputs(
        {
            "image_name": image_name,
            "image": image_ref,
            "version": version,
            "index_digest": index_digest,
            "tags": ",".join(release_tags),
            "release_tag": release_tag,
        }
    )


def _validate_release_inspection(
    inspection: JsonMap,
    *,
    source_reference: str,
    source_revision: str,
    version: str,
) -> str:
    index_digest = inspection.get("Digest")
    if not isinstance(index_digest, str) or not index_digest.startswith("sha256:"):
        _fail(f"Could not resolve digest for immutable source {source_reference}.")

    labels = _json_map(inspection.get("Labels"))
    if labels is None:
        _fail(f"Immutable source {source_reference} has no OCI labels.")
    if labels.get("org.opencontainers.image.revision") != source_revision:
        _fail(f"Immutable source {source_reference} was not built from revision {source_revision}.")
    if labels.get("org.opencontainers.image.version") != version:
        _fail(f"Immutable source {source_reference} does not carry OCI version {version}.")
    return index_digest


def _command_plan(args: argparse.Namespace) -> None:
    _require_checkout_revision(args.sha)
    images = _load_images()
    _validate_images(images)
    options = PlanOptions(
        event_name=args.event_name,
        ref_name=args.ref_name,
        default_branch=args.default_branch,
        before=args.before,
        sha=args.sha,
        max_stages=args.max_stages,
        scope=args.scope,
        target=args.target,
    )
    plan = _build_plan(images, options)
    _write_json(Path(args.output), plan)
    _write_stdout(f"Planned {len(plan['images'])} image(s).")


def _command_github_outputs(args: argparse.Namespace) -> None:
    with Path(args.build_plan).open("r", encoding="utf-8") as handle:
        plan = json.load(handle)
    _write_stdout(_github_outputs(plan))


def _command_plan_summary(args: argparse.Namespace) -> None:
    plan = _load_json(Path(args.build_plan))
    _write_stdout(_plan_summary(plan))


def _parser() -> argparse.ArgumentParser:  # noqa: PLR0915
    root_parser = argparse.ArgumentParser(description="Plan and validate container monorepo builds.")
    subparsers = root_parser.add_subparsers(dest="command", required=True)

    validate_parser = subparsers.add_parser("validate")
    validate_parser.set_defaults(func=_command_validate)

    validate_versions_parser = subparsers.add_parser("validate-versions")
    validate_versions_parser.add_argument("--before")
    validate_versions_parser.set_defaults(func=_command_validate_versions)

    plan_parser = subparsers.add_parser("plan")
    plan_parser.add_argument("--event-name", default=os.environ.get("GITHUB_EVENT_NAME", "workflow_dispatch"))
    plan_parser.add_argument("--ref-name", default=os.environ.get("GITHUB_REF_NAME", ""))
    plan_parser.add_argument("--default-branch", default=os.environ.get("GITHUB_DEFAULT_BRANCH", "main"))
    plan_parser.add_argument("--before", default=os.environ.get("GITHUB_EVENT_BEFORE"))
    plan_parser.add_argument("--sha", default=os.environ.get("GITHUB_SHA", ""))
    plan_parser.add_argument("--max-stages", type=int)
    plan_parser.add_argument("--scope", default=os.environ.get("BUILD_SCOPE", "all"))
    plan_parser.add_argument("--target", default=os.environ.get("BUILD_TARGET"))
    plan_parser.add_argument("--output", default="build-plan.json")
    plan_parser.set_defaults(func=_command_plan)

    outputs_parser = subparsers.add_parser("github-outputs")
    outputs_parser.add_argument("build_plan")
    outputs_parser.set_defaults(func=_command_github_outputs)

    summary_parser = subparsers.add_parser("plan-summary")
    summary_parser.add_argument("build_plan")
    summary_parser.set_defaults(func=_command_plan_summary)

    build_arch_parser = subparsers.add_parser("build-arch-image")
    build_arch_parser.add_argument("--plan", required=True)
    build_arch_parser.add_argument("--entry-json", required=True)
    build_arch_parser.add_argument("--output-dir", required=True)
    build_arch_parser.add_argument("--dependency-results-dir")
    build_arch_parser.add_argument("--payload-dir")
    build_arch_parser.add_argument("--use-published-dependency-fallback", action="store_true")
    build_arch_parser.set_defaults(func=_command_build_arch_image)

    local_test_parser = subparsers.add_parser("test-podman-image")
    local_test_parser.add_argument("--image", required=True)
    local_test_parser.add_argument("--architecture", choices=sorted(RUNNERS), default="amd64")
    local_test_parser.add_argument("--skip-nested", action="store_true")
    local_test_parser.add_argument("--evidence", help="write structured per-architecture runtime evidence here")
    local_test_parser.set_defaults(func=_command_test_podman_image)

    publish_parser = subparsers.add_parser("publish-image")
    publish_parser.add_argument("--plan", required=True)
    publish_parser.add_argument("--entry-json", required=True)
    publish_parser.add_argument("--archives-dir", required=True)
    publish_parser.add_argument("--output-dir", required=True)
    publish_parser.add_argument("--default-branch", required=True)
    publish_parser.set_defaults(func=_command_publish_image)

    promote_parser = subparsers.add_parser("promote-image")
    promote_parser.add_argument("--image", required=True)
    promote_parser.add_argument("--digest", required=True)
    promote_parser.add_argument("--default-branch", required=True)
    promote_parser.add_argument("--build-result")
    promote_parser.set_defaults(func=_command_promote_image)

    rollback_parser = subparsers.add_parser("rollback-image")
    rollback_parser.add_argument("--image", required=True)
    rollback_parser.add_argument("--tag", required=True)
    rollback_parser.add_argument("--digest", required=True)
    rollback_parser.add_argument("--expected-current-digest", required=True)
    rollback_parser.add_argument("--reason", required=True)
    rollback_parser.set_defaults(func=_command_rollback_image)

    generate_workflow_parser = subparsers.add_parser("generate-workflow")
    generate_workflow_parser.add_argument("--check", action="store_true")
    generate_workflow_parser.set_defaults(func=_command_generate_workflow)

    finalize_release_parser = subparsers.add_parser("finalize-release")
    finalize_release_parser.add_argument("--image", required=True)
    finalize_release_parser.add_argument("--build-result", required=True)
    finalize_release_parser.add_argument("--default-branch", required=True)
    finalize_release_parser.set_defaults(func=_command_finalize_release)

    return root_parser


def _main() -> int:
    args = _parser().parse_args()
    try:
        args.func(args)
    except ContainerEngineError as error:
        _write_stderr(f"container-engine: {error}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
