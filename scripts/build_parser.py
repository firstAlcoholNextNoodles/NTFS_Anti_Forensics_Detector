#!/usr/bin/env python3
"""Build the Rust parser and install a verified native bundle into the package."""

from __future__ import annotations

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tempfile
import tomllib

PROJECT_ROOT = Path(__file__).resolve().parents[1]
PARSER_ROOT = PROJECT_ROOT / "native" / "AdvancedParser"
MANIFEST_PATH = PARSER_ROOT / "Cargo.toml"
DEFAULT_BUNDLE_ROOT = (
    PROJECT_ROOT
    / "src"
    / "ntfs_anti_forensics_detector"
    / "resources"
    / "parser"
)
TARGET_PATTERN = re.compile(r"^[a-zA-Z0-9_.-]+$")
MACHINE_NAMES = {
    "amd64": "x86_64",
    "x86_64": "x86_64",
    "aarch64": "aarch64",
    "arm64": "aarch64",
}
NATIVE_TARGETS = {
    ("darwin", "x86_64"): "x86_64-apple-darwin",
    ("darwin", "aarch64"): "aarch64-apple-darwin",
    ("linux", "x86_64"): "x86_64-unknown-linux-gnu",
    ("linux", "aarch64"): "aarch64-unknown-linux-gnu",
    ("windows", "x86_64"): "x86_64-pc-windows-msvc",
    ("windows", "aarch64"): "aarch64-pc-windows-msvc",
}


def native_target() -> str:
    system = platform.system().lower()
    machine = MACHINE_NAMES.get(platform.machine().lower(), platform.machine().lower())
    try:
        return NATIVE_TARGETS[(system, machine)]
    except KeyError as error:
        raise SystemExit(
            f"Unsupported native build platform: system={system!r}, machine={machine!r}"
        ) from error


def file_sha256(path: Path) -> str:
    digest = sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def atomic_copy(source: Path, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{destination.name}.", dir=destination.parent
    )
    os.close(descriptor)
    temporary_path = Path(temporary_name)
    try:
        shutil.copyfile(source, temporary_path)
        if os.name != "nt":
            temporary_path.chmod(0o755)
        temporary_path.replace(destination)
    finally:
        temporary_path.unlink(missing_ok=True)


def atomic_json(data: dict[str, object], destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{destination.name}.", dir=destination.parent
    )
    temporary_path = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            json.dump(data, stream, ensure_ascii=False, indent=2, sort_keys=True)
            stream.write("\n")
        temporary_path.replace(destination)
    finally:
        temporary_path.unlink(missing_ok=True)


def build_parser(*, target: str, cargo: str, bundle_root: Path) -> Path:
    if TARGET_PATTERN.fullmatch(target) is None:
        raise SystemExit(f"Invalid Rust target: {target!r}")
    if not MANIFEST_PATH.is_file():
        raise SystemExit(f"Parser Cargo.toml does not exist: {MANIFEST_PATH}")

    cargo_manifest = tomllib.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    parser_version = cargo_manifest["package"]["version"]
    binary_name = "ntfs_af_full.exe" if "windows" in target else "ntfs_af_full"

    command = [
        cargo,
        "build",
        "--release",
        "--manifest-path",
        str(MANIFEST_PATH),
        "--target",
        target,
    ]
    completed = subprocess.run(command, shell=False, check=False)
    if completed.returncode != 0:
        raise SystemExit(f"Cargo build failed with exit code {completed.returncode}")

    compiled_binary = PARSER_ROOT / "target" / target / "release" / binary_name
    if not compiled_binary.is_file():
        raise SystemExit(f"Cargo did not produce the expected binary: {compiled_binary}")

    bundle_directory = bundle_root / target
    bundled_binary = bundle_directory / binary_name
    atomic_copy(compiled_binary, bundled_binary)
    binary_hash = file_sha256(bundled_binary)
    atomic_json(
        {
            "binary": binary_name,
            "parser_name": "ntfs_af_full",
            "parser_version": parser_version,
            "schema_version": 1,
            "sha256": binary_hash,
            "target": target,
        },
        bundle_directory / "manifest.json",
    )
    return bundled_binary


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Build and bundle the native ntfs_af_full parser"
    )
    parser.add_argument("--target", default=native_target())
    parser.add_argument("--cargo", default=shutil.which("cargo"))
    parser.add_argument("--bundle-root", type=Path, default=DEFAULT_BUNDLE_ROOT)
    arguments = parser.parse_args()
    if arguments.cargo is None:
        raise SystemExit("cargo was not found in PATH; install the Rust toolchain first")

    bundled_binary = build_parser(
        target=arguments.target,
        cargo=arguments.cargo,
        bundle_root=arguments.bundle_root.resolve(),
    )
    print(bundled_binary)


if __name__ == "__main__":
    main()
