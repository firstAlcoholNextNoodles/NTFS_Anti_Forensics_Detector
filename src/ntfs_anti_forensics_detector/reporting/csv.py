"""Atomic creation of the assignment-defined detection result CSV."""

from __future__ import annotations

import csv
from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4

from ntfs_anti_forensics_detector.detectors import (
    DetectionLabel,
    ModelInferenceRunResult,
)


_DISPLAY_LABELS = {
    "hiding": "Hiding",
    "wiping": "Wiping",
    "timestomping": "Timestomping",
}


class ResultCsvError(RuntimeError):
    """The final result CSV could not be published safely."""


@dataclass(frozen=True, slots=True)
class ResultCsvSummary:
    """Published result CSV path and detected row count."""

    path: Path
    row_count: int


def write_result_csv(
    inference: ModelInferenceRunResult,
    output_path: str | Path,
) -> ResultCsvSummary:
    """Write only detected file/technique rows using the fixed three columns."""

    destination = Path(output_path).expanduser()
    if destination.is_symlink():
        raise ResultCsvError(f"Result CSV cannot be a symbolic link: {destination}")
    if destination.exists():
        raise ResultCsvError(f"Result CSV already exists: {destination}")
    if destination.parent.is_symlink():
        raise ResultCsvError(
            f"Result CSV directory cannot be a symbolic link: {destination.parent}"
        )
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination = destination.resolve(strict=False)
    except OSError as error:
        raise ResultCsvError(
            f"Cannot prepare result CSV directory {destination.parent}: {error}"
        ) from error

    temporary = destination.with_name(
        f".{destination.name}.{uuid4().hex}.tmp"
    )
    row_count = 0
    published = False
    try:
        with temporary.open("x", encoding="utf-8", newline="") as stream:
            writer = csv.writer(stream, lineterminator="\n")
            writer.writerow(("entry", "filename", "label"))
            for technique_result in inference.results:
                try:
                    display_label = _DISPLAY_LABELS[technique_result.technique]
                except KeyError as error:
                    raise ResultCsvError(
                        "Unsupported technique in inference result: "
                        f"{technique_result.technique}"
                    ) from error
                for row in technique_result.rows:
                    if row.label is not DetectionLabel.DETECTED:
                        continue
                    writer.writerow((row.entry_number, row.filename, display_label))
                    row_count += 1
            stream.flush()
        temporary.replace(destination)
        published = True
    except ResultCsvError:
        raise
    except (OSError, csv.Error) as error:
        raise ResultCsvError(f"Cannot write result CSV {destination}: {error}") from error
    finally:
        if not published:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass

    return ResultCsvSummary(path=destination, row_count=row_count)
