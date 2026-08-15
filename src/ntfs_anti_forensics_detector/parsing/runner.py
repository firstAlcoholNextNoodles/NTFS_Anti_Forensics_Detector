"""Safe subprocess boundary for the bundled Rust NTFS parser."""

from __future__ import annotations

import csv
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import shutil
import subprocess
import tempfile

from .binary import ParserBinary, resolve_parser
from .errors import (
    ParserExecutionError,
    ParserInputChangedError,
    ParserInputError,
    ParserOutputError,
)

_OUTPUT_CONTRACT = {
    "mft.csv": ("entry_number", 64),
    "usn.csv": ("usn", 31),
    "logfile.csv": ("lsn", 41),
}


@dataclass(frozen=True, slots=True)
class ArtifactFingerprint:
    """Input identity recorded before and after parser execution."""

    size: int
    sha256: str


@dataclass(frozen=True, slots=True)
class ParserRunResult:
    """Validated parser outputs and execution metadata."""

    output_directory: Path
    mft_csv: Path
    usn_csv: Path
    logfile_csv: Path
    binary: ParserBinary
    input_fingerprints: dict[str, ArtifactFingerprint]
    stdout: str
    stderr: str


def _fingerprint(path: Path) -> ArtifactFingerprint:
    digest = sha256()
    size = 0
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            size += len(chunk)
            digest.update(chunk)
    return ArtifactFingerprint(size=size, sha256=digest.hexdigest())


def _required_input(path_value: str | Path, label: str) -> Path:
    path = Path(path_value).expanduser()
    try:
        path = path.resolve(strict=True)
    except OSError as error:
        raise ParserInputError(f"{label} input does not exist: {path}") from error
    if not path.is_file():
        raise ParserInputError(f"{label} input is not a regular file: {path}")
    if path.stat().st_size == 0:
        raise ParserInputError(f"{label} input is empty: {path}")
    return path


def _validate_distinct_inputs(inputs: dict[str, Path]) -> None:
    resolved_paths = list(inputs.values())
    if len(set(resolved_paths)) != len(resolved_paths):
        raise ParserInputError("MFT, J, and LogFile inputs must be three distinct files")


def _validate_outputs(output_directory: Path) -> None:
    entries = list(output_directory.iterdir())
    actual_names = {entry.name for entry in entries}
    expected_names = set(_OUTPUT_CONTRACT)
    if actual_names != expected_names:
        raise ParserOutputError(
            "Parser output files do not match the contract: "
            f"expected {sorted(expected_names)}, got {sorted(actual_names)}"
        )

    for name, (first_column, column_count) in _OUTPUT_CONTRACT.items():
        path = output_directory / name
        if not path.is_file() or path.is_symlink() or path.stat().st_size == 0:
            raise ParserOutputError(f"Parser output is not a non-empty regular file: {path}")
        try:
            with path.open("r", encoding="utf-8", newline="") as stream:
                header = next(csv.reader(stream))
        except (OSError, UnicodeError, csv.Error, StopIteration) as error:
            raise ParserOutputError(f"Cannot read CSV header from {path}: {error}") from error
        if len(header) != column_count or header[0] != first_column:
            raise ParserOutputError(
                f"Invalid {name} header: expected {column_count} columns beginning "
                f"with {first_column!r}, got {len(header)} columns"
            )


def run_parser(
    *,
    mft_path: str | Path,
    j_path: str | Path,
    logfile_path: str | Path,
    output_directory: str | Path,
    binary_path: str | Path | None = None,
    timeout_seconds: float | None = None,
) -> ParserRunResult:
    """Run the Rust parser without a shell and atomically publish valid CSVs."""

    if timeout_seconds is not None and timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be greater than zero")

    inputs = {
        "mft": _required_input(mft_path, "MFT"),
        "j": _required_input(j_path, "J"),
        "logfile": _required_input(logfile_path, "LogFile"),
    }
    _validate_distinct_inputs(inputs)
    try:
        before = {name: _fingerprint(path) for name, path in inputs.items()}
    except OSError as error:
        raise ParserInputError(f"Cannot fingerprint parser input: {error}") from error

    binary = resolve_parser(binary_path)
    output_path = Path(output_directory).expanduser().resolve(strict=False)
    if output_path.exists():
        raise ParserOutputError(f"Parser output directory already exists: {output_path}")
    output_path.parent.mkdir(parents=True, exist_ok=True)

    temporary_path = Path(
        tempfile.mkdtemp(prefix=f".{output_path.name}.parser-", dir=output_path.parent)
    )
    published = False
    try:
        command = [
            str(binary.path),
            str(inputs["mft"]),
            str(inputs["j"]),
            str(inputs["logfile"]),
            str(temporary_path),
        ]
        try:
            completed = subprocess.run(
                command,
                shell=False,
                check=False,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=timeout_seconds,
            )
        except subprocess.TimeoutExpired as error:
            raise ParserExecutionError(
                f"Parser exceeded timeout of {timeout_seconds} seconds"
            ) from error
        except OSError as error:
            raise ParserExecutionError(f"Cannot execute parser binary: {error}") from error

        if completed.returncode != 0:
            message = completed.stderr.strip() or completed.stdout.strip() or "no output"
            raise ParserExecutionError(
                f"Parser exited with code {completed.returncode}: {message}"
            )

        try:
            after = {name: _fingerprint(path) for name, path in inputs.items()}
        except OSError as error:
            raise ParserInputChangedError(
                f"Cannot verify parser inputs after execution: {error}"
            ) from error
        changed = [name for name in inputs if before[name] != after[name]]
        if changed:
            raise ParserInputChangedError(
                f"Input artifacts changed while parsing: {', '.join(changed)}"
            )

        _validate_outputs(temporary_path)
        temporary_path.replace(output_path)
        published = True
        return ParserRunResult(
            output_directory=output_path,
            mft_csv=output_path / "mft.csv",
            usn_csv=output_path / "usn.csv",
            logfile_csv=output_path / "logfile.csv",
            binary=binary,
            input_fingerprints=before,
            stdout=completed.stdout,
            stderr=completed.stderr,
        )
    finally:
        if not published and temporary_path.exists():
            shutil.rmtree(temporary_path)
