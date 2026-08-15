"""Render the currently defined CLI screens without analysis data."""

from __future__ import annotations

from pathlib import Path
import sys
from typing import TextIO

from ntfs_anti_forensics_detector import __version__
from ntfs_anti_forensics_detector.intake import ArtifactPaths
from ntfs_anti_forensics_detector.orchestrator import (
    AnalysisStage,
    StageProgress,
    StageStatus,
)

from .presenter import ConsolePresenter


def _preview_progress() -> tuple[StageProgress, ...]:
    return tuple(
        StageProgress(
            stage,
            StageStatus.COMPLETED
            if stage is AnalysisStage.INPUT_VALIDATION
            else StageStatus.RUNNING
            if stage is AnalysisStage.PARSING
            else StageStatus.PENDING,
        )
        for stage in AnalysisStage
    )


def main(
    *,
    output_stream: TextIO | None = None,
    error_stream: TextIO | None = None,
    width: int | None = None,
) -> int:
    """Print a static UI preview without validating files or running the pipeline."""

    output = output_stream or sys.stdout
    error = error_stream or sys.stderr
    presenter = ConsolePresenter(output, error, width=width)

    presenter.show_banner(__version__)
    presenter.show_notice("[UI PREVIEW] 실제 파일 검증과 분석은 수행하지 않습니다.")
    presenter.show_input_summary(
        ArtifactPaths(
            mft=Path("/evidence/$MFT"),
            j=Path("/evidence/$J"),
            logfile=Path("/evidence/$LogFile"),
            output=Path("/analysis/case-001"),
        )
    )
    presenter.show_notice("분석을 시작하시겠습니까? [Y/n] y")
    presenter.show_notice("")
    presenter.show_progress("20260815-031501-a12f", _preview_progress())
    presenter.show_notice("")
    presenter.show_notice(
        "[UI PREVIEW] 완료 화면은 요구사항 확정 후 구현됩니다."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
