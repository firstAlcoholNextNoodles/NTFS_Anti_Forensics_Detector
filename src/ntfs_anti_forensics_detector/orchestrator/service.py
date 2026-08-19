"""Sequential orchestration of the complete NTFS analysis pipeline."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import re
from uuid import uuid4

from ntfs_anti_forensics_detector import __version__
from ntfs_anti_forensics_detector.detectors import (
    ModelParquetInputs,
    run_model_inference,
)
from ntfs_anti_forensics_detector.features import extract_feature_parquets
from ntfs_anti_forensics_detector.intake import ArtifactPaths, validate_artifact_paths
from ntfs_anti_forensics_detector.parsing import (
    ParserInputChangedError,
    run_parser,
)
from ntfs_anti_forensics_detector.reporting import write_result_csv
from ntfs_anti_forensics_detector.storage import (
    ANALYSIS_DATABASE_FILENAME,
    load_parser_csvs,
    persist_pipeline_state,
)

from .events import (
    AnalysisStage,
    ProgressCallback,
    ProgressTracker,
    StageStatus,
)
from .result import (
    AnalysisOutcome,
    AnalysisPipelineError,
    AnalysisRunResult,
    AnalysisWorkspace,
)


_ANALYSIS_ID_PATTERN = re.compile(r"^[0-9]{8}-[0-9]{6}-[0-9a-f]{8}$")


def generate_analysis_id() -> str:
    """Create a sortable, directory-safe, collision-resistant analysis ID."""

    timestamp = datetime.now().astimezone().strftime("%Y%m%d-%H%M%S")
    return f"{timestamp}-{uuid4().hex[:8]}"


def _workspace(output_root: Path, analysis_id: str) -> AnalysisWorkspace:
    if _ANALYSIS_ID_PATTERN.fullmatch(analysis_id) is None:
        raise ValueError(f"Invalid analysis_id: {analysis_id!r}")
    if output_root.is_symlink():
        raise ValueError(f"Output root cannot be a symbolic link: {output_root}")
    try:
        output_root.mkdir(parents=True, exist_ok=True)
        resolved_root = output_root.resolve(strict=True)
        analysis_root = resolved_root / analysis_id
        analysis_root.mkdir(exist_ok=False)
    except OSError as error:
        raise RuntimeError(
            f"Cannot create analysis directory below {output_root}: {error}"
        ) from error
    return AnalysisWorkspace(
        analysis_id=analysis_id,
        root=analysis_root,
        parsed_directory=analysis_root / "parsed",
        feature_directory=analysis_root / "features",
        database_path=analysis_root / ANALYSIS_DATABASE_FILENAME,
        result_csv_path=analysis_root / "result.csv",
    )


def _stage_key(stage: AnalysisStage) -> str:
    return stage.name.lower()


def _persist(
    workspace: AnalysisWorkspace,
    *,
    parser_version: str | None,
    status: str,
    stage: AnalysisStage,
    started_at: datetime,
    finished_at: datetime | None = None,
    result_csv_path: Path | None = None,
    model_success_count: int = 0,
    model_failure_count: int = 0,
    error_message: str | None = None,
) -> None:
    persist_pipeline_state(
        database_path=workspace.database_path,
        analysis_id=workspace.analysis_id,
        tool_version=__version__,
        parser_version=parser_version,
        status=status,
        stage=_stage_key(stage),
        started_at=started_at,
        finished_at=finished_at,
        result_csv_path=result_csv_path,
        model_success_count=model_success_count,
        model_failure_count=model_failure_count,
        error_message=error_message,
    )


def _failure_details(error: Exception) -> tuple[str, ...]:
    return (str(error),)


def run_analysis(
    paths: ArtifactPaths,
    *,
    progress_callback: ProgressCallback | None = None,
    analysis_id: str | None = None,
    parser_binary_path: str | Path | None = None,
    parser_timeout_seconds: float | None = None,
) -> AnalysisRunResult:
    """Run Parser, Loader, Feature extraction, models, and reporting in order."""

    selected_analysis_id = analysis_id or generate_analysis_id()
    tracker = ProgressTracker(selected_analysis_id, progress_callback)
    started_at = datetime.now(timezone.utc)
    workspace: AnalysisWorkspace | None = None
    parser_version: str | None = None
    current_stage = AnalysisStage.INPUT_VALIDATION
    inference = None

    try:
        tracker.start(current_stage)
        validated_paths = validate_artifact_paths(
            mft=paths.mft,
            j=paths.j,
            logfile=paths.logfile,
            output=paths.output,
        )
        workspace = _workspace(validated_paths.output, selected_analysis_id)
        tracker.finish(
            current_stage,
            details=(f"Analysis directory: {workspace.root}",),
        )

        current_stage = AnalysisStage.PARSING
        tracker.start(current_stage)
        parser_result = run_parser(
            mft_path=validated_paths.mft,
            j_path=validated_paths.j,
            logfile_path=validated_paths.logfile,
            output_directory=workspace.parsed_directory,
            binary_path=parser_binary_path,
            timeout_seconds=parser_timeout_seconds,
        )
        parser_version = parser_result.binary.version or (
            f"external-{parser_result.binary.sha256[:12]}"
        )
        tracker.finish(current_stage)

        current_stage = AnalysisStage.CSV_VALIDATION
        tracker.start(current_stage)
        tracker.finish(
            current_stage,
            details=("mft.csv", "usn.csv", "logfile.csv"),
        )

        current_stage = AnalysisStage.DATABASE_LOAD
        tracker.start(current_stage)
        load_result = load_parser_csvs(
            analysis_id=selected_analysis_id,
            analysis_directory=workspace.root,
            mft_csv=parser_result.mft_csv,
            usn_csv=parser_result.usn_csv,
            logfile_csv=parser_result.logfile_csv,
            tool_version=__version__,
            parser_version=parser_version,
        )
        load_details = tuple(
            f"{item.artifact_type}: {item.row_count} rows"
            for item in load_result.artifacts
        )
        load_status = (
            StageStatus.WARNING if load_result.warnings else StageStatus.COMPLETED
        )
        tracker.finish(current_stage, load_status, load_details)
        _persist(
            workspace,
            parser_version=parser_version,
            status="running",
            stage=current_stage,
            started_at=started_at,
        )

        current_stage = AnalysisStage.FEATURE_EXTRACTION
        tracker.start(current_stage)
        _persist(
            workspace,
            parser_version=parser_version,
            status="running",
            stage=current_stage,
            started_at=started_at,
        )
        feature_result = extract_feature_parquets(
            database_path=load_result.database_path,
            output_directory=workspace.feature_directory,
            analysis_id=selected_analysis_id,
        )
        feature_details = tuple(
            f"{item.technique}: {item.row_count} rows"
            for item in feature_result.artifacts
        )
        feature_status = (
            StageStatus.WARNING
            if any(item.row_count == 0 for item in feature_result.artifacts)
            else StageStatus.COMPLETED
        )
        tracker.finish(current_stage, feature_status, feature_details)

        current_stage = AnalysisStage.MODEL_INFERENCE
        tracker.start(current_stage)
        _persist(
            workspace,
            parser_version=parser_version,
            status="running",
            stage=current_stage,
            started_at=started_at,
        )
        feature_paths = {
            item.technique: item.parquet_path for item in feature_result.artifacts
        }
        inference = run_model_inference(
            ModelParquetInputs(
                hiding=feature_paths["hiding"],
                wiping=feature_paths["wiping"],
                timestomping=feature_paths["timestomping"],
            )
        )
        if not inference.results:
            failure_messages = "; ".join(
                f"{item.technique}: {item.message}" for item in inference.failures
            )
            raise RuntimeError(f"All detector models failed: {failure_messages}")
        inference_status = (
            StageStatus.WARNING
            if inference.failures
            else StageStatus.COMPLETED
        )
        inference_details = tuple(
            [
                f"{item.technique}: {len(item.rows)} predictions"
                for item in inference.results
            ]
            + [
                f"{item.technique}: failed ({item.stage})"
                for item in inference.failures
            ]
        )
        tracker.finish(current_stage, inference_status, inference_details)

        current_stage = AnalysisStage.RESULT_GENERATION
        tracker.start(current_stage)
        _persist(
            workspace,
            parser_version=parser_version,
            status="running",
            stage=current_stage,
            started_at=started_at,
            model_success_count=len(inference.results),
            model_failure_count=len(inference.failures),
        )
        report = write_result_csv(inference, workspace.result_csv_path)
        tracker.finish(
            current_stage,
            details=(f"result.csv: {report.row_count} detected rows",),
        )

        outcome = (
            AnalysisOutcome.PARTIAL
            if inference.failures
            else AnalysisOutcome.SUCCESS
        )
        _persist(
            workspace,
            parser_version=parser_version,
            status="partial" if inference.failures else "completed",
            stage=current_stage,
            started_at=started_at,
            finished_at=datetime.now(timezone.utc),
            result_csv_path=report.path,
            model_success_count=len(inference.results),
            model_failure_count=len(inference.failures),
        )
        return AnalysisRunResult(
            outcome=outcome,
            workspace=workspace,
            parser=parser_result,
            load=load_result,
            features=feature_result,
            inference=inference,
            report=report,
            progress=tracker.snapshot,
        )
    except KeyboardInterrupt as error:
        if tracker.snapshot[current_stage.value - 1].status is StageStatus.RUNNING:
            tracker.finish(current_stage, StageStatus.CANCELLED)
        if workspace is not None:
            try:
                _persist(
                    workspace,
                    parser_version=parser_version,
                    status="cancelled",
                    stage=current_stage,
                    started_at=started_at,
                    finished_at=datetime.now(timezone.utc),
                    model_success_count=len(inference.results) if inference else 0,
                    model_failure_count=len(inference.failures) if inference else 0,
                    error_message="Analysis cancelled",
                )
            except Exception as persistence_error:
                error.add_note(
                    f"Could not persist cancelled pipeline state: {persistence_error}"
                )
        raise
    except Exception as error:
        if tracker.snapshot[current_stage.value - 1].status is StageStatus.RUNNING:
            tracker.finish(
                current_stage,
                StageStatus.FAILED,
                _failure_details(error),
            )
        if workspace is not None:
            try:
                _persist(
                    workspace,
                    parser_version=parser_version,
                    status="failed",
                    stage=current_stage,
                    started_at=started_at,
                    finished_at=datetime.now(timezone.utc),
                    model_success_count=len(inference.results) if inference else 0,
                    model_failure_count=len(inference.failures) if inference else 0,
                    error_message=str(error),
                )
            except Exception as persistence_error:
                error.add_note(
                    f"Could not persist failed pipeline state: {persistence_error}"
                )
        raise AnalysisPipelineError(
            f"{current_stage.label} failed: {error}",
            analysis_id=selected_analysis_id,
            stage=current_stage,
            workspace=workspace,
            progress=tracker.snapshot,
            integrity_failure=isinstance(error, ParserInputChangedError),
        ) from error
