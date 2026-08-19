"""UI-facing analysis progress contracts for the future orchestrator."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum, IntEnum


class AnalysisStage(IntEnum):
    """Stable order of analysis stages shown by the CLI."""

    INPUT_VALIDATION = 1
    PARSING = 2
    CSV_VALIDATION = 3
    DATABASE_LOAD = 4
    FEATURE_EXTRACTION = 5
    MODEL_INFERENCE = 6
    RESULT_GENERATION = 7

    @property
    def label(self) -> str:
        return {
            AnalysisStage.INPUT_VALIDATION: "입력 검증",
            AnalysisStage.PARSING: "NTFS 파싱",
            AnalysisStage.CSV_VALIDATION: "CSV 검증",
            AnalysisStage.DATABASE_LOAD: "DuckDB 적재",
            AnalysisStage.FEATURE_EXTRACTION: "Feature 추출",
            AnalysisStage.MODEL_INFERENCE: "AI 모델 추론",
            AnalysisStage.RESULT_GENERATION: "결과 생성",
        }[self]


class StageStatus(Enum):
    """Possible UI states for an analysis stage."""

    PENDING = "대기"
    RUNNING = "진행 중"
    COMPLETED = "완료"
    WARNING = "경고"
    SKIPPED = "건너뜀"
    FAILED = "실패"
    CANCELLED = "취소"


@dataclass(frozen=True, slots=True)
class StageProgress:
    """Current state for one stage, optionally with post-completion details."""

    stage: AnalysisStage
    status: StageStatus
    details: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if (
            self.stage is AnalysisStage.PARSING
            and self.status is StageStatus.RUNNING
            and self.details
        ):
            raise ValueError(
                "Parser 실행 중에는 아티팩트별 완료 상태를 표시할 수 없습니다."
            )


ProgressCallback = Callable[[str, tuple[StageProgress, ...]], None]


class ProgressTracker:
    """Enforce monotonic stage transitions and publish immutable snapshots."""

    def __init__(
        self,
        analysis_id: str,
        callback: ProgressCallback | None = None,
    ) -> None:
        self.analysis_id = analysis_id
        self.callback = callback
        self._progress = {
            stage: StageProgress(stage, StageStatus.PENDING)
            for stage in AnalysisStage
        }

    @property
    def snapshot(self) -> tuple[StageProgress, ...]:
        return tuple(self._progress[stage] for stage in AnalysisStage)

    def _publish(self) -> None:
        if self.callback is not None:
            self.callback(self.analysis_id, self.snapshot)

    def start(self, stage: AnalysisStage) -> None:
        current = self._progress[stage]
        if current.status is not StageStatus.PENDING:
            raise ValueError(f"Stage {stage.name} is not pending")
        if any(
            item.status is StageStatus.RUNNING
            for item in self._progress.values()
        ):
            raise ValueError("Only one analysis stage can be running")
        earlier = tuple(item for item in AnalysisStage if item.value < stage.value)
        if any(
            self._progress[item].status
            not in {StageStatus.COMPLETED, StageStatus.WARNING}
            for item in earlier
        ):
            raise ValueError(f"Earlier stages are not complete before {stage.name}")
        self._progress[stage] = StageProgress(stage, StageStatus.RUNNING)
        self._publish()

    def finish(
        self,
        stage: AnalysisStage,
        status: StageStatus = StageStatus.COMPLETED,
        details: tuple[str, ...] = (),
    ) -> None:
        if status not in {
            StageStatus.COMPLETED,
            StageStatus.WARNING,
            StageStatus.FAILED,
            StageStatus.CANCELLED,
        }:
            raise ValueError(f"Invalid terminal stage status: {status}")
        if self._progress[stage].status is not StageStatus.RUNNING:
            raise ValueError(f"Stage {stage.name} is not running")
        self._progress[stage] = StageProgress(stage, status, details)
        if status in {StageStatus.FAILED, StageStatus.CANCELLED}:
            for later in AnalysisStage:
                if (
                    later.value > stage.value
                    and self._progress[later].status is StageStatus.PENDING
                ):
                    self._progress[later] = StageProgress(
                        later,
                        StageStatus.SKIPPED,
                    )
        self._publish()


def pending_progress() -> tuple[StageProgress, ...]:
    """Return a complete seven-stage pending snapshot."""

    return tuple(StageProgress(stage, StageStatus.PENDING) for stage in AnalysisStage)
