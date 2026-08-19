"""Tests for the assignment-defined result.csv contract."""

import csv
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from ntfs_anti_forensics_detector.detectors import (
    DetectionLabel,
    FileDetectionResult,
    ModelInferenceRunResult,
    TechniqueInferenceResult,
)
from ntfs_anti_forensics_detector.reporting import ResultCsvError, write_result_csv


def _row(entry: int, filename: str, technique: str, label: int):
    return FileDetectionResult(
        analysis_id="analysis-1",
        entry_number=entry,
        sequence_number=1,
        filename=filename,
        technique=technique,
        label=DetectionLabel(label),
    )


class ResultCsvTests(unittest.TestCase):
    def test_writes_only_detected_rows_with_fixed_columns(self) -> None:
        inference = ModelInferenceRunResult(
            results=(
                TechniqueInferenceResult(
                    technique="hiding",
                    parquet_path=Path("hiding.parquet"),
                    rows=(
                        _row(3, "comma,name.txt", "hiding", 1),
                        _row(4, "normal.txt", "hiding", 0),
                    ),
                ),
                TechniqueInferenceResult(
                    technique="wiping",
                    parquet_path=Path("wiping.parquet"),
                    rows=(_row(3, "comma,name.txt", "wiping", 1),),
                ),
            ),
            failures=(),
        )
        with TemporaryDirectory() as temporary_directory:
            output = Path(temporary_directory) / "result.csv"

            summary = write_result_csv(inference, output)

            with output.open(encoding="utf-8", newline="") as stream:
                rows = list(csv.reader(stream))
            self.assertEqual(
                rows,
                [
                    ["entry", "filename", "label"],
                    ["3", "comma,name.txt", "Hiding"],
                    ["3", "comma,name.txt", "Wiping"],
                ],
            )
            self.assertEqual(summary.row_count, 2)

            with self.assertRaisesRegex(ResultCsvError, "already exists"):
                write_result_csv(inference, output)

    def test_no_detection_writes_header_only(self) -> None:
        inference = ModelInferenceRunResult(
            results=(
                TechniqueInferenceResult(
                    technique="timestomping",
                    parquet_path=Path("timestomping.parquet"),
                    rows=(_row(5, "clean.txt", "timestomping", 0),),
                ),
            ),
            failures=(),
        )
        with TemporaryDirectory() as temporary_directory:
            output = Path(temporary_directory) / "result.csv"
            summary = write_result_csv(inference, output)

            self.assertEqual(
                output.read_text(encoding="utf-8"),
                "entry,filename,label\n",
            )
            self.assertEqual(summary.row_count, 0)


if __name__ == "__main__":
    unittest.main()
