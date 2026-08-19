"""Discovery and integrity verification for bundled parser binaries."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import re

from .errors import (
    ParserBinaryIntegrityError,
    ParserBinaryNotFoundError,
    UnsupportedParserPlatformError,
)

_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
_MACHINE_NAMES = {
    "amd64": "x86_64",
    "x86_64": "x86_64",
    "aarch64": "aarch64",
    "arm64": "aarch64",
}
_TARGETS = {
    ("darwin", "x86_64"): "x86_64-apple-darwin",
    ("darwin", "aarch64"): "aarch64-apple-darwin",
    ("linux", "x86_64"): "x86_64-unknown-linux-gnu",
    ("linux", "aarch64"): "aarch64-unknown-linux-gnu",
    ("windows", "x86_64"): "x86_64-pc-windows-msvc",
    ("windows", "aarch64"): "aarch64-pc-windows-msvc",
}


@dataclass(frozen=True, slots=True)
class ParserBinary:
    """A verified parser executable and its build identity."""

    path: Path
    target: str
    version: str | None
    sha256: str


def runtime_target(*, system: str | None = None, machine: str | None = None) -> str:
    """Return the Rust target triple used by the current native runtime."""

    normalized_system = (system or platform.system()).lower()
    raw_machine = (machine or platform.machine()).lower()
    normalized_machine = _MACHINE_NAMES.get(raw_machine)
    target = _TARGETS.get((normalized_system, normalized_machine or raw_machine))
    if target is None:
        raise UnsupportedParserPlatformError(
            "No bundled parser target for "
            f"system={normalized_system!r}, machine={raw_machine!r}"
        )
    return target


def _file_sha256(path: Path) -> str:
    digest = sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _default_resource_root() -> Path:
    return Path(__file__).resolve().parents[1] / "resources" / "parser"


def resolve_bundled_parser(
    *, resource_root: str | Path | None = None, target: str | None = None
) -> ParserBinary:
    """Locate the current platform bundle and verify its manifest and hash."""

    selected_target = target or runtime_target()
    root = Path(resource_root) if resource_root is not None else _default_resource_root()
    bundle_directory = root / selected_target
    manifest_path = bundle_directory / "manifest.json"
    if not manifest_path.is_file():
        raise ParserBinaryNotFoundError(
            f"Parser bundle manifest does not exist: {manifest_path}"
        )

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ParserBinaryIntegrityError(
            f"Cannot read parser manifest {manifest_path}: {error}"
        ) from error

    expected_binary_name = (
        "ntfs_af_full.exe" if "windows" in selected_target else "ntfs_af_full"
    )
    required_values = {
        "schema_version": 1,
        "parser_name": "ntfs_af_full",
        "target": selected_target,
        "binary": expected_binary_name,
    }
    for key, expected in required_values.items():
        if manifest.get(key) != expected:
            raise ParserBinaryIntegrityError(
                f"Invalid parser manifest field {key!r}: expected {expected!r}"
            )

    version = manifest.get("parser_version")
    expected_hash = manifest.get("sha256")
    if not isinstance(version, str) or not version:
        raise ParserBinaryIntegrityError("Parser manifest has no parser_version")
    if not isinstance(expected_hash, str) or _SHA256_PATTERN.fullmatch(expected_hash) is None:
        raise ParserBinaryIntegrityError("Parser manifest has an invalid SHA-256")

    binary_path = bundle_directory / expected_binary_name
    if not binary_path.is_file() or binary_path.is_symlink():
        raise ParserBinaryNotFoundError(
            f"Parser executable is missing or is not a regular file: {binary_path}"
        )
    if os.name != "nt" and not os.access(binary_path, os.X_OK):
        raise ParserBinaryIntegrityError(
            f"Parser executable does not have execute permission: {binary_path}"
        )

    actual_hash = _file_sha256(binary_path)
    if actual_hash != expected_hash:
        raise ParserBinaryIntegrityError(
            f"Parser binary SHA-256 mismatch for {binary_path}"
        )
    return ParserBinary(binary_path, selected_target, version, actual_hash)


def resolve_parser(binary_path: str | Path | None = None) -> ParserBinary:
    """Resolve a bundled parser, or an explicit executable for development/tests."""

    if binary_path is None:
        return resolve_bundled_parser()

    path = Path(binary_path).expanduser()
    try:
        path = path.resolve(strict=True)
    except OSError as error:
        raise ParserBinaryNotFoundError(f"Parser executable does not exist: {path}") from error
    if not path.is_file():
        raise ParserBinaryNotFoundError(f"Parser executable is not a file: {path}")
    if os.name != "nt" and not os.access(path, os.X_OK):
        raise ParserBinaryIntegrityError(
            f"Parser executable does not have execute permission: {path}"
        )
    return ParserBinary(path, "external", None, _file_sha256(path))
