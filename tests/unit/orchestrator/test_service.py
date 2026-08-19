"""Tests for complete pipeline orchestration and terminal state persistence."""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from ntfs_anti_forensics_detector.detectors import (
    DetectionLabel,
    FileDetectionResult,
    ModelInferenceRunResult,
    TechniqueInferenceFailure,
    TechniqueInferenceResult,
)
from ntfs_anti_forensics_detector.features import (
    FeatureExtractionResult,
    FeatureParquetResult,
)
from ntfs_anti_forensics_detector.intake import ArtifactPaths
from ntfs_anti_forensics_detector.orchestrator import (
    AnalysisOutcome,
    AnalysisPipelineError,
    AnalysisStage,
    run_analysis,
)
from ntfs_anti_forensics_detector.parsing import ParserBinary, ParserRunResult
from ntfs_anti_forensics_detector.storage import (
    ParserCsvLoadResult,
    read_pipeline_state,
)


ANALYSIS_ID = "20260819-120000-deadbeef"


class OrchestratorServiceTests(unittest.TestCase):
    def _inputs(self, root: Path) -> ArtifactPaths:
        mft = root / "MFT.bin"
        j = root / "UsnJrnl_J.bin"
        logfile = root / "LogFile.bin"
        for index, path in enumerate((mft, j, logfile), start=1):
            path.write_bytes(bytes([index]))
        output = root / "output"
        output.mkdir()
        return ArtifactPaths(mft=mft, j=j, logfile=logfile, output=output)

    def _parser_result(self, analysis_root: Path) -> ParserRunResult:
        parsed = analysis_root / "parsed"
        return ParserRunResult(
            output_directory=parsed,
            mft_csv=parsed / "mft.csv",
            usn_csv=parsed / "usn.csv",
            logfile_csv=parsed / "logfile.csv",
            binary=ParserBinary(
                path=Path("parser"),
                target="test",
                version="1.0.0",
                sha256="a" * 64,
            ),
            input_fingerprints={},
            stdout="",
            stderr="",
        )

    def _features(self, analysis_root: Path) -> FeatureExtractionResult:
        artifacts = tuple(
            FeatureParquetResult(
                technique=technique,
                parquet_path=analysis_root / "features" / f"{technique}.parquet",
                row_count=1,
                feature_count=1,
                columns=(
                    "analysis_id",
                    "entry_number",
                    "sequence_number",
                    "filename",
                ),
            )
            for technique in ("hiding", "wiping", "timestomping")
        )
        return FeatureExtractionResult(
            analysis_id=ANALYSIS_ID,
            database_path=analysis_root / "NTFS_Anti_Forensics_Detector.duckdb",
            output_directory=analysis_root / "features",
            artifacts=artifacts,
        )

    def _inference(self, *, partial: bool = False) -> ModelInferenceRunResult:
        results = []
        for technique in ("hiding", "wiping", "timestomping"):
            if partial and technique == "wiping":
                continue
            results.append(
                TechniqueInferenceResult(
                    technique=technique,
                    parquet_path=Path(f"{technique}.parquet"),
                    rows=(
                        FileDetectionResult(
                            analysis_id=ANALYSIS_ID,
                            entry_number=42,
                            sequence_number=1,
                            filename="sample.txt",
                            technique=technique,
                            label=DetectionLabel.DETECTED,
                        ),
                    ),
                )
            )
        failures = (
            (
                TechniqueInferenceFailure(
                    technique="wiping",
                    parquet_path=Path("wiping.parquet"),
                    stage="empty_input",
                    message="zero rows",
                ),
            )
            if partial
            else ()
        )
        return ModelInferenceRunResult(tuple(results), failures)

    def _patched_pipeline(self, analysis_root: Path, inference):
        database = analysis_root / "NTFS_Anti_Forensics_Detector.duckdb"
        return (
            patch(
                "ntfs_anti_forensics_detector.orchestrator.service.run_parser",
                return_value=self._parser_result(analysis_root),
            ),
            patch(
                "ntfs_anti_forensics_detector.orchestrator.service.load_parser_csvs",
                return_value=ParserCsvLoadResult(ANALYSIS_ID, database, (), ()),
            ),
            patch(
                "ntfs_anti_forensics_detector.orchestrator.service.extract_feature_parquets",
                return_value=self._features(analysis_root),
            ),
            patch(
                "ntfs_anti_forensics_detector.orchestrator.service.run_model_inference",
                return_value=inference,
            ),
        )

    def test_runs_all_stages_and_persists_completed_state(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            paths = self._inputs(root)
            analysis_root = paths.output / ANALYSIS_ID
            database = analysis_root / "NTFS_Anti_Forensics_Detector.duckdb"
            snapshots = []
            patches = self._patched_pipeline(analysis_root, self._inference())

            with patches[0], patches[1], patches[2], patches[3]:
                result = run_analysis(
                    paths,
                    analysis_id=ANALYSIS_ID,
                    progress_callback=lambda _, progress: snapshots.append(progress),
                )

            state = read_pipeline_state(database, ANALYSIS_ID)
            self.assertEqual(result.outcome, AnalysisOutcome.SUCCESS)
            self.assertEqual(state.status, "completed")
            self.assertEqual(state.model_success_count, 3)
            self.assertEqual(result.report.row_count, 3)
            self.assertEqual(
                snapshots[-1][AnalysisStage.RESULT_GENERATION.value - 1].status.value,
                "완료",
            )

    def test_partial_model_failure_returns_partial_and_persists_counts(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            paths = self._inputs(root)
            analysis_root = paths.output / ANALYSIS_ID
            database = analysis_root / "NTFS_Anti_Forensics_Detector.duckdb"
            patches = self._patched_pipeline(
                analysis_root,
                self._inference(partial=True),
            )

            with patches[0], patches[1], patches[2], patches[3]:
                result = run_analysis(paths, analysis_id=ANALYSIS_ID)

            state = read_pipeline_state(database, ANALYSIS_ID)
            self.assertEqual(result.outcome, AnalysisOutcome.PARTIAL)
            self.assertEqual(state.status, "partial")
            self.assertEqual(state.model_success_count, 2)
            self.assertEqual(state.model_failure_count, 1)

    def test_all_model_failures_are_terminal_failure_without_result_csv(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            paths = self._inputs(root)
            analysis_root = paths.output / ANALYSIS_ID
            database = analysis_root / "NTFS_Anti_Forensics_Detector.duckdb"
            failures = tuple(
                TechniqueInferenceFailure(
                    technique=technique,
                    parquet_path=Path(f"{technique}.parquet"),
                    stage="empty_input",
                    message="zero rows",
                )
                for technique in ("hiding", "wiping", "timestomping")
            )
            patches = self._patched_pipeline(
                analysis_root,
                ModelInferenceRunResult((), failures),
            )

            with patches[0], patches[1], patches[2], patches[3]:
                with self.assertRaises(AnalysisPipelineError):
                    run_analysis(paths, analysis_id=ANALYSIS_ID)

            state = read_pipeline_state(database, ANALYSIS_ID)
            self.assertEqual(state.status, "failed")
            self.assertEqual(state.model_failure_count, 3)
            self.assertFalse((analysis_root / "result.csv").exists())


if __name__ == "__main__":
    unittest.main()
