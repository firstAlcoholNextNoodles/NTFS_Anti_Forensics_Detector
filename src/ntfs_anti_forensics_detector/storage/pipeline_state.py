"""Persistence of the overall analysis pipeline state."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Final

from .database import initialize_database, open_database
from .errors import StorageError


PIPELINE_STATUSES: Final = frozenset(
    {"running", "completed", "partial", "failed", "cancelled"}
)
PIPELINE_STAGES: Final = frozenset(
    {
        "input_validation",
        "parsing",
        "csv_validation",
        "database_load",
        "feature_extraction",
        "model_inference",
        "result_generation",
    }
)
_TERMINAL_STATUSES: Final = frozenset(
    {"completed", "partial", "failed", "cancelled"}
)


@dataclass(frozen=True, slots=True)
class PipelineState:
    """Persisted state of one complete analysis pipeline."""

    analysis_id: str
    status: str
    stage: str
    started_at: datetime
    finished_at: datetime | None
    result_csv_path: Path | None
    model_success_count: int
    model_failure_count: int
    error_message: str | None


def _required_value(value: str, field: str, allowed: frozenset[str]) -> str:
    if value not in allowed:
        raise ValueError(
            f"Unsupported {field}: {value!r}; expected one of {sorted(allowed)}"
        )
    return value


def persist_pipeline_state(
    *,
    database_path: str | Path,
    analysis_id: str,
    tool_version: str,
    parser_version: str | None,
    status: str,
    stage: str,
    started_at: datetime,
    finished_at: datetime | None = None,
    result_csv_path: str | Path | None = None,
    model_success_count: int = 0,
    model_failure_count: int = 0,
    error_message: str | None = None,
) -> PipelineState:
    """Insert or update an analysis run without overwriting loader metadata."""

    if not analysis_id or not analysis_id.strip():
        raise ValueError("analysis_id cannot be empty")
    if not tool_version or not tool_version.strip():
        raise ValueError("tool_version cannot be empty")
    _required_value(status, "pipeline status", PIPELINE_STATUSES)
    _required_value(stage, "pipeline stage", PIPELINE_STAGES)
    if started_at.tzinfo is None:
        raise ValueError("started_at must be timezone-aware")
    if finished_at is not None and finished_at.tzinfo is None:
        raise ValueError("finished_at must be timezone-aware")
    if status in _TERMINAL_STATUSES and finished_at is None:
        raise ValueError(f"finished_at is required for terminal status {status}")
    if status == "running" and finished_at is not None:
        raise ValueError("running pipeline state cannot have finished_at")
    if model_success_count < 0 or model_failure_count < 0:
        raise ValueError("model counts cannot be negative")

    resolved_database = initialize_database(database_path)
    result_path = (
        str(Path(result_csv_path).expanduser().resolve(strict=False))
        if result_csv_path is not None
        else None
    )
    with open_database(resolved_database) as connection:
        row = connection.execute(
            """
            SELECT pipeline_status
            FROM metadata.analysis_runs
            WHERE analysis_id = ?
            """,
            [analysis_id],
        ).fetchone()
        if row is None:
            connection.execute(
                """
                INSERT INTO metadata.analysis_runs (
                    analysis_id,
                    started_at,
                    status,
                    tool_version,
                    parser_version
                ) VALUES (?, ?, 'not_loaded', ?, ?)
                """,
                [analysis_id, started_at, tool_version, parser_version],
            )
        elif row[0] in _TERMINAL_STATUSES:
            raise StorageError(
                f"Pipeline state is already terminal for analysis_id {analysis_id}: "
                f"{row[0]}"
            )

        connection.execute(
            """
            UPDATE metadata.analysis_runs
            SET
                pipeline_status = ?,
                pipeline_stage = ?,
                pipeline_started_at = COALESCE(pipeline_started_at, ?),
                pipeline_finished_at = ?,
                result_csv_path = ?,
                model_success_count = ?,
                model_failure_count = ?,
                pipeline_error_message = ?
            WHERE analysis_id = ?
            """,
            [
                status,
                stage,
                started_at,
                finished_at,
                result_path,
                model_success_count,
                model_failure_count,
                error_message,
                analysis_id,
            ],
        )

    return read_pipeline_state(resolved_database, analysis_id)


def read_pipeline_state(
    database_path: str | Path,
    analysis_id: str,
) -> PipelineState:
    """Read one persisted pipeline state."""

    with open_database(database_path, read_only=True) as connection:
        row = connection.execute(
            """
            SELECT
                pipeline_status,
                pipeline_stage,
                pipeline_started_at,
                pipeline_finished_at,
                result_csv_path,
                model_success_count,
                model_failure_count,
                pipeline_error_message
            FROM metadata.analysis_runs
            WHERE analysis_id = ?
            """,
            [analysis_id],
        ).fetchone()
    if row is None:
        raise StorageError(f"Unknown analysis_id: {analysis_id}")
    if row[0] is None or row[1] is None or row[2] is None:
        raise StorageError(f"Pipeline state is not initialized: {analysis_id}")
    return PipelineState(
        analysis_id=analysis_id,
        status=str(row[0]),
        stage=str(row[1]),
        started_at=row[2],
        finished_at=row[3],
        result_csv_path=Path(row[4]) if row[4] is not None else None,
        model_success_count=int(row[5] or 0),
        model_failure_count=int(row[6] or 0),
        error_message=str(row[7]) if row[7] is not None else None,
    )
