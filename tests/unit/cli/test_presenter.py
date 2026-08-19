"""Snapshot-style tests for terminal progress and error rendering."""

from io import StringIO
from pathlib import Path
import unittest

from ntfs_anti_forensics_detector.cli.presenter import ConsolePresenter
from ntfs_anti_forensics_detector.detectors import (
    DetectionLabel,
    FileDetectionResult,
    ModelInferenceRunResult,
    TechniqueInferenceFailure,
    TechniqueInferenceResult,
)
from ntfs_anti_forensics_detector.orchestrator import (
    AnalysisStage,
    StageProgress,
    StageStatus,
)


class PresenterTests(unittest.TestCase):
    def test_renders_parser_running_without_artifact_completion(self) -> None:
        output = StringIO()
        presenter = ConsolePresenter(output, StringIO(), width=120)
        progress = (
            StageProgress(AnalysisStage.INPUT_VALIDATION, StageStatus.COMPLETED),
            StageProgress(AnalysisStage.PARSING, StageStatus.RUNNING),
            StageProgress(AnalysisStage.CSV_VALIDATION, StageStatus.PENDING),
        )

        presenter.show_progress("analysis-1", progress)

        rendered = output.getvalue()
        self.assertIn("[2/7] NTFS 파싱", rendered)
        self.assertIn("진행 중", rendered)
        self.assertNotIn("MFT 완료", rendered)

    def test_error_includes_exit_code_and_escapes_control_text(self) -> None:
        error = StringIO()
        presenter = ConsolePresenter(StringIO(), error)

        presenter.show_error(2, "bad\x1b[31m")

        self.assertEqual(error.getvalue(), "오류 [종료 코드 2]: bad\\x1b[31m\n")

    def test_renders_file_results_and_isolated_failure(self) -> None:
        output = StringIO()
        presenter = ConsolePresenter(output, StringIO(), width=160)
        inference = ModelInferenceRunResult(
            results=(
                TechniqueInferenceResult(
                    technique="hiding",
                    parquet_path=Path("hiding.parquet"),
                    rows=(
                        FileDetectionResult(
                            analysis_id="analysis-1",
                            entry_number=42,
                            sequence_number=1,
                            filename="sample.txt",
                            technique="hiding",
                            label=DetectionLabel.DETECTED,
                        ),
                    ),
                ),
            ),
            failures=(
                TechniqueInferenceFailure(
                    technique="wiping",
                    parquet_path=Path("wiping.parquet"),
                    stage="empty_input",
                    message="zero rows",
                ),
            ),
        )

        presenter.show_detection_results(inference)

        rendered = output.getvalue()
        self.assertIn("HIDING: entry=42 filename=sample.txt DETECTED", rendered)
        self.assertIn("WIPING: FAILED (empty_input) zero rows", rendered)


if __name__ == "__main__":
    unittest.main()
