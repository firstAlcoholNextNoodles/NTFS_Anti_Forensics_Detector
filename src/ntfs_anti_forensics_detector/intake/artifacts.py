"""Validation of the three required NTFS artifacts and output path."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


class ArtifactValidationError(ValueError):
    """Raised when CLI artifact paths do not satisfy the input contract."""


@dataclass(frozen=True, slots=True)
class ArtifactPaths:
    """Canonical paths accepted by the analysis pipeline."""

    mft: Path
    j: Path
    logfile: Path
    output: Path


def _input_file(value: str | Path, label: str) -> Path:
    path = Path(value).expanduser()
    try:
        path = path.resolve(strict=True)
    except (OSError, RuntimeError) as error:
        raise ArtifactValidationError(f"{label} 파일을 찾을 수 없습니다: {path}") from error
    if not path.is_file():
        raise ArtifactValidationError(f"{label} 입력이 일반 파일이 아닙니다: {path}")
    try:
        size = path.stat().st_size
    except OSError as error:
        raise ArtifactValidationError(f"{label} 파일 정보를 읽을 수 없습니다: {path}") from error
    if size == 0:
        raise ArtifactValidationError(f"{label} 입력 파일이 비어 있습니다: {path}")
    return path


def validate_artifact_paths(
    *,
    mft: str | Path,
    j: str | Path,
    logfile: str | Path,
    output: str | Path,
) -> ArtifactPaths:
    """Validate and canonicalize CLI paths without modifying the filesystem."""

    inputs = {
        "$MFT": _input_file(mft, "$MFT"),
        "$J": _input_file(j, "$J"),
        "$LogFile": _input_file(logfile, "$LogFile"),
    }
    if len(set(inputs.values())) != len(inputs):
        raise ArtifactValidationError(
            "$MFT, $J, $LogFile은 서로 다른 세 파일이어야 합니다."
        )

    output_path = Path(output).expanduser()
    try:
        output_path = output_path.resolve(strict=False)
    except (OSError, RuntimeError) as error:
        raise ArtifactValidationError(
            f"출력 경로를 해석할 수 없습니다: {output_path}"
        ) from error
    if output_path.is_symlink():
        raise ArtifactValidationError(
            f"출력 루트가 심볼릭 링크입니다: {output_path}"
        )
    if output_path.exists() and not output_path.is_dir():
        raise ArtifactValidationError(
            f"출력 루트가 디렉터리가 아닙니다: {output_path}"
        )

    return ArtifactPaths(
        mft=inputs["$MFT"],
        j=inputs["$J"],
        logfile=inputs["$LogFile"],
        output=output_path,
    )
