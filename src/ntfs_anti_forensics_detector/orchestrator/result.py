"""Final outcome contracts for one analysis pipeline run."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from pathlib import Path

from ntfs_anti_forensics_detector.detectors import ModelInferenceRunResult
from ntfs_anti_forensics_detector.features import FeatureExtractionResult
from ntfs_anti_forensics_detector.parsing import ParserRunResult
from ntfs_anti_forensics_detector.reporting import ResultCsvSummary
from ntfs_anti_forensics_detector.storage import ParserCsvLoadResult

from .events import AnalysisStage, StageProgress


class AnalysisOutcome(Enum):
    """Terminal non-error outcomes returned by the orchestrator."""

    SUCCESS = "success"
    PARTIAL = "partial"


@dataclass(frozen=True, slots=True)
class AnalysisWorkspace:
    """All paths owned by one unique analysis ID."""

    analysis_id: str
    root: Path
    parsed_directory: Path
    feature_directory: Path
    database_path: Path
    result_csv_path: Path


@dataclass(frozen=True, slots=True)
class AnalysisRunResult:
    """Successful or partially successful complete pipeline result."""

    outcome: AnalysisOutcome
    workspace: AnalysisWorkspace
    parser: ParserRunResult
    load: ParserCsvLoadResult
    features: FeatureExtractionResult
    inference: ModelInferenceRunResult
    report: ResultCsvSummary
    progress: tuple[StageProgress, ...]


class AnalysisPipelineError(RuntimeError):
    """An unrecoverable stage failure with preserved analysis context."""

    def __init__(
        self,
        message: str,
        *,
        analysis_id: str,
        stage: AnalysisStage,
        workspace: AnalysisWorkspace | None,
        progress: tuple[StageProgress, ...],
        integrity_failure: bool = False,
    ) -> None:
        super().__init__(message)
        self.analysis_id = analysis_id
        self.stage = stage
        self.workspace = workspace
        self.progress = progress
        self.integrity_failure = integrity_failure
