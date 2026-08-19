"""Tests for persisted overall pipeline state."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from ntfs_anti_forensics_detector.storage import (
    StorageError,
    persist_pipeline_state,
    read_pipeline_state,
)


class PipelineStateTests(unittest.TestCase):
    def test_persists_running_then_completed_state(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            database = Path(temporary_directory) / "analysis.duckdb"
            started = datetime(2026, 8, 19, tzinfo=timezone.utc)
            result_csv = Path(temporary_directory) / "result.csv"

            running = persist_pipeline_state(
                database_path=database,
                analysis_id="analysis-1",
                tool_version="0.1.0",
                parser_version="1.0.0",
                status="running",
                stage="feature_extraction",
                started_at=started,
            )
            completed = persist_pipeline_state(
                database_path=database,
                analysis_id="analysis-1",
                tool_version="0.1.0",
                parser_version="1.0.0",
                status="completed",
                stage="result_generation",
                started_at=started,
                finished_at=started + timedelta(seconds=5),
                result_csv_path=result_csv,
                model_success_count=3,
            )

            self.assertEqual(running.status, "running")
            self.assertEqual(completed.status, "completed")
            self.assertEqual(completed.model_success_count, 3)
            self.assertEqual(completed.result_csv_path, result_csv.resolve())
            self.assertEqual(read_pipeline_state(database, "analysis-1"), completed)

            with self.assertRaisesRegex(StorageError, "already terminal"):
                persist_pipeline_state(
                    database_path=database,
                    analysis_id="analysis-1",
                    tool_version="0.1.0",
                    parser_version="1.0.0",
                    status="running",
                    stage="model_inference",
                    started_at=started,
                )

    def test_terminal_state_requires_finish_time(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            with self.assertRaisesRegex(ValueError, "finished_at"):
                persist_pipeline_state(
                    database_path=Path(temporary_directory) / "analysis.duckdb",
                    analysis_id="analysis-1",
                    tool_version="0.1.0",
                    parser_version=None,
                    status="failed",
                    stage="parsing",
                    started_at=datetime.now(timezone.utc),
                )


if __name__ == "__main__":
    unittest.main()
