"""Tests for UI-facing analysis progress events."""

import unittest

from ntfs_anti_forensics_detector.orchestrator import (
    AnalysisStage,
    ProgressTracker,
    StageProgress,
    StageStatus,
    pending_progress,
)


class AnalysisEventTests(unittest.TestCase):
    def test_pending_snapshot_contains_all_seven_stages(self) -> None:
        progress = pending_progress()

        self.assertEqual(len(progress), 7)
        self.assertEqual(progress[0].stage, AnalysisStage.INPUT_VALIDATION)
        self.assertTrue(all(item.status is StageStatus.PENDING for item in progress))

    def test_running_parser_cannot_claim_artifact_completion(self) -> None:
        with self.assertRaisesRegex(ValueError, "Parser 실행 중"):
            StageProgress(
                AnalysisStage.PARSING,
                StageStatus.RUNNING,
                ("MFT 완료",),
            )

    def test_tracker_enforces_order_and_skips_after_failure(self) -> None:
        snapshots = []
        tracker = ProgressTracker(
            "analysis-1",
            lambda analysis_id, progress: snapshots.append(
                (analysis_id, progress)
            ),
        )

        tracker.start(AnalysisStage.INPUT_VALIDATION)
        tracker.finish(AnalysisStage.INPUT_VALIDATION)
        tracker.start(AnalysisStage.PARSING)
        tracker.finish(AnalysisStage.PARSING, StageStatus.FAILED)

        self.assertEqual(snapshots[-1][0], "analysis-1")
        self.assertEqual(
            snapshots[-1][1][AnalysisStage.PARSING.value - 1].status,
            StageStatus.FAILED,
        )
        self.assertTrue(
            all(
                item.status is StageStatus.SKIPPED
                for item in snapshots[-1][1][AnalysisStage.PARSING.value :]
            )
        )

    def test_tracker_rejects_out_of_order_stage(self) -> None:
        tracker = ProgressTracker("analysis-1")

        with self.assertRaisesRegex(ValueError, "Earlier stages"):
            tracker.start(AnalysisStage.PARSING)


if __name__ == "__main__":
    unittest.main()
