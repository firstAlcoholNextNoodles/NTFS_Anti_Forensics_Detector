"""Tests for UI-facing analysis progress events."""

import unittest

from ntfs_anti_forensics_detector.orchestrator import (
    AnalysisStage,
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


if __name__ == "__main__":
    unittest.main()
