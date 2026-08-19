"""Atomic, read-only loading of native parser CSVs into an analysis DuckDB."""

from __future__ import annotations

import csv
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
import re
from typing import Final

import duckdb

from .database import initialize_database, open_database
from .errors import (
    CsvContractError,
    CsvIntegrityError,
    CsvLoadError,
    DuplicateAnalysisError,
    StorageError,
)

ANALYSIS_DATABASE_FILENAME: Final = "NTFS_Anti_Forensics_Detector.duckdb"
PARSER_SCHEMA_VERSION: Final = 1

_ARTIFACT_FILES: Final = {
    "mft": "mft.csv",
    "usn": "usn.csv",
    "logfile": "logfile.csv",
}
_JSON_COLUMNS: Final = {
    "mft": ("attr_attribute_list_json", "det_detail_json"),
    "usn": (),
    "logfile": (),
}
_TYPE_PATTERN = re.compile(r"^[A-Z][A-Z0-9_]*(?:\([0-9, ]+\))?$")


@dataclass(frozen=True, slots=True)
class CsvFingerprint:
    """Content identity of a parser CSV at one point in time."""

    size: int
    sha256: str


@dataclass(frozen=True, slots=True)
class CsvLoadWarning:
    """A non-fatal condition retained with a successful CSV load."""

    artifact_type: str
    code: str
    column_name: str
    affected_row_count: int
    message: str


@dataclass(frozen=True, slots=True)
class ArtifactLoadResult:
    """Committed result for one parser CSV."""

    artifact_type: str
    csv_path: Path
    row_count: int
    fingerprint: CsvFingerprint
    warning_count: int


@dataclass(frozen=True, slots=True)
class ParserCsvLoadResult:
    """Committed result for an all-or-nothing three-CSV load."""

    analysis_id: str
    database_path: Path
    artifacts: tuple[ArtifactLoadResult, ...]
    warnings: tuple[CsvLoadWarning, ...]


@dataclass(frozen=True, slots=True)
class _Column:
    name: str
    duckdb_type: str


@dataclass(frozen=True, slots=True)
class _PreparedCsv:
    artifact_type: str
    path: Path
    columns: tuple[_Column, ...]
    before: CsvFingerprint


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _fingerprint(path: Path) -> CsvFingerprint:
    digest = sha256()
    size = 0
    try:
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                size += len(chunk)
                digest.update(chunk)
    except OSError as error:
        raise CsvLoadError(
            f"Cannot fingerprint parser CSV {path}: {error}",
            stage="integrity_verification",
            csv_path=str(path),
            error_code="CSV_FINGERPRINT_FAILED",
        ) from error
    return CsvFingerprint(size=size, sha256=digest.hexdigest())


def _analysis_directory(path_value: str | Path) -> Path:
    path = Path(path_value).expanduser()
    if path.is_symlink():
        raise StorageError(f"Analysis directory cannot be a symbolic link: {path}")
    if path.exists() and not path.is_dir():
        raise StorageError(f"Analysis directory path is not a directory: {path}")
    try:
        path.mkdir(parents=True, exist_ok=True)
        return path.resolve(strict=True)
    except OSError as error:
        raise StorageError(f"Cannot create analysis directory {path}: {error}") from error


def _required_csv(path_value: str | Path, artifact_type: str) -> Path:
    expected_name = _ARTIFACT_FILES[artifact_type]
    path = Path(path_value).expanduser()
    if path.is_symlink():
        raise CsvContractError(
            f"{artifact_type} CSV cannot be a symbolic link: {path}",
            stage="file_validation",
            artifact_type=artifact_type,
            csv_path=str(path),
            error_code="CSV_SYMLINK_REJECTED",
        )
    try:
        path = path.resolve(strict=True)
    except OSError as error:
        raise CsvContractError(
            f"{artifact_type} CSV does not exist: {path}",
            stage="file_validation",
            artifact_type=artifact_type,
            csv_path=str(path),
            error_code="CSV_NOT_FOUND",
        ) from error
    if not path.is_file():
        raise CsvContractError(
            f"{artifact_type} CSV is not a regular file: {path}",
            stage="file_validation",
            artifact_type=artifact_type,
            csv_path=str(path),
            error_code="CSV_NOT_REGULAR_FILE",
        )
    if path.name != expected_name:
        raise CsvContractError(
            f"Invalid {artifact_type} CSV filename: expected {expected_name}, got {path.name}",
            stage="file_validation",
            artifact_type=artifact_type,
            csv_path=str(path),
            error_code="CSV_FILENAME_MISMATCH",
        )
    if path.stat().st_size == 0:
        raise CsvContractError(
            f"{artifact_type} CSV is empty and has no header: {path}",
            stage="header_validation",
            artifact_type=artifact_type,
            csv_path=str(path),
            error_code="CSV_HEADER_MISSING",
        )
    return path


def _quote_identifier(value: str) -> str:
    return '"' + value.replace('"', '""') + '"'


def _quote_string(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _table_columns(
    connection: duckdb.DuckDBPyConnection,
    artifact_type: str,
) -> tuple[_Column, ...]:
    table_name = f"parsed.{artifact_type}"
    rows = connection.execute(f"PRAGMA table_info({_quote_string(table_name)})").fetchall()
    if len(rows) < 3:
        raise StorageError(f"Parsed table has no CSV column contract: {table_name}")
    names = [str(row[1]) for row in rows]
    if names[:2] != ["analysis_id", "source_row_number"] or names[-1] != "ingested_at":
        raise StorageError(f"Parsed table management columns are invalid: {table_name}")

    columns: list[_Column] = []
    for row in rows[2:-1]:
        name = str(row[1])
        duckdb_type = str(row[2])
        if _TYPE_PATTERN.fullmatch(duckdb_type) is None:
            raise StorageError(
                f"Unsupported DuckDB type in {table_name}.{name}: {duckdb_type}"
            )
        columns.append(_Column(name=name, duckdb_type=duckdb_type))
    return tuple(columns)


def _validate_header(path: Path, artifact_type: str, columns: tuple[_Column, ...]) -> None:
    try:
        with path.open("r", encoding="utf-8", newline="") as stream:
            header = next(csv.reader(stream, strict=True))
    except (OSError, UnicodeError, csv.Error, StopIteration) as error:
        raise CsvContractError(
            f"Cannot read {artifact_type} CSV header from {path}: {error}",
            stage="header_validation",
            artifact_type=artifact_type,
            csv_path=str(path),
            error_code="CSV_HEADER_INVALID",
        ) from error

    expected = [column.name for column in columns]
    if header != expected:
        raise CsvContractError(
            f"Invalid {artifact_type} CSV header: expected {len(expected)} native parser "
            f"columns in the defined order, got {len(header)} columns",
            stage="header_validation",
            artifact_type=artifact_type,
            csv_path=str(path),
            error_code="CSV_HEADER_MISMATCH",
        )


def _prepare_csv(
    connection: duckdb.DuckDBPyConnection,
    path_value: str | Path,
    artifact_type: str,
) -> _PreparedCsv:
    path = _required_csv(path_value, artifact_type)
    columns = _table_columns(connection, artifact_type)
    _validate_header(path, artifact_type, columns)
    try:
        before = _fingerprint(path)
    except CsvLoadError as error:
        if error.artifact_type is None:
            error.artifact_type = artifact_type
        raise
    return _PreparedCsv(
        artifact_type=artifact_type,
        path=path,
        columns=columns,
        before=before,
    )


def _read_csv_expression(prepared: _PreparedCsv) -> str:
    column_map = ", ".join(
        f"{_quote_string(column.name)}: 'VARCHAR'" for column in prepared.columns
    )
    return f"""
        read_csv(
            ?,
            columns = {{{column_map}}},
            auto_detect = false,
            header = true,
            delim = ',',
            quote = '"',
            escape = '"',
            nullstr = '',
            strict_mode = true,
            ignore_errors = false
        )
    """


def _insert_csv(
    connection: duckdb.DuckDBPyConnection,
    prepared: _PreparedCsv,
    analysis_id: str,
    ingested_at: datetime,
) -> int:
    artifact_type = prepared.artifact_type
    target_columns = [
        "analysis_id",
        "source_row_number",
        *(column.name for column in prepared.columns),
        "ingested_at",
    ]
    expressions = [
        "?",
        "row_number() OVER ()",
        *(
            _quote_identifier(column.name)
            if column.duckdb_type == "VARCHAR"
            else f"CAST({_quote_identifier(column.name)} AS {column.duckdb_type})"
            for column in prepared.columns
        ),
        "?",
    ]
    sql = f"""
        INSERT INTO parsed.{_quote_identifier(artifact_type)} (
            {', '.join(_quote_identifier(column) for column in target_columns)}
        )
        SELECT {', '.join(expressions)}
        FROM {_read_csv_expression(prepared)}
    """
    try:
        connection.execute(sql, [analysis_id, ingested_at, str(prepared.path)])
    except duckdb.ConversionException as error:
        raise CsvLoadError(
            f"Type conversion failed while loading {artifact_type} CSV {prepared.path}: {error}",
            stage="type_conversion",
            artifact_type=artifact_type,
            csv_path=str(prepared.path),
            error_code="CSV_TYPE_CONVERSION_FAILED",
        ) from error
    except duckdb.InvalidInputException as error:
        raise CsvLoadError(
            f"Malformed {artifact_type} CSV {prepared.path}: {error}",
            stage="csv_parsing",
            artifact_type=artifact_type,
            csv_path=str(prepared.path),
            error_code="CSV_PARSE_FAILED",
        ) from error
    except duckdb.Error as error:
        raise CsvLoadError(
            f"Database insert failed for {artifact_type} CSV {prepared.path}: {error}",
            stage="database_insert",
            artifact_type=artifact_type,
            csv_path=str(prepared.path),
            error_code="CSV_DATABASE_INSERT_FAILED",
        ) from error

    row_count = connection.execute(
        f"SELECT count(*) FROM parsed.{_quote_identifier(artifact_type)} "
        "WHERE analysis_id = ?",
        [analysis_id],
    ).fetchone()[0]
    return int(row_count)


def _collect_warnings(
    connection: duckdb.DuckDBPyConnection,
    analysis_id: str,
    artifact_type: str,
    row_count: int,
) -> list[CsvLoadWarning]:
    warnings: list[CsvLoadWarning] = []
    if row_count == 0:
        warnings.append(
            CsvLoadWarning(
                artifact_type=artifact_type,
                code="EMPTY_PARSER_RESULT",
                column_name="",
                affected_row_count=0,
                message="Parser CSV has a valid header but contains no data records",
            )
        )

    for column_name in _JSON_COLUMNS[artifact_type]:
        invalid_count = connection.execute(
            f"""
            SELECT count(*)
            FROM parsed.{_quote_identifier(artifact_type)}
            WHERE analysis_id = ?
              AND {_quote_identifier(column_name)} IS NOT NULL
              AND NOT json_valid({_quote_identifier(column_name)})
            """,
            [analysis_id],
        ).fetchone()[0]
        if invalid_count:
            warnings.append(
                CsvLoadWarning(
                    artifact_type=artifact_type,
                    code="INVALID_JSON",
                    column_name=column_name,
                    affected_row_count=int(invalid_count),
                    message=f"Invalid JSON was preserved verbatim in {column_name}",
                )
            )
    return warnings


def _insert_success_metadata(
    connection: duckdb.DuckDBPyConnection,
    *,
    analysis_id: str,
    prepared: _PreparedCsv,
    after: CsvFingerprint,
    parser_schema_version: int,
    row_count: int,
    started_at: datetime,
    finished_at: datetime,
    warnings: list[CsvLoadWarning],
) -> None:
    connection.execute(
        """
        INSERT INTO metadata.parser_csv_loads (
            analysis_id,
            artifact_type,
            csv_path,
            parser_schema_version,
            size_before,
            sha256_before,
            size_after,
            sha256_after,
            row_count,
            load_status,
            started_at,
            finished_at,
            warning_count
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'success', ?, ?, ?)
        """,
        [
            analysis_id,
            prepared.artifact_type,
            str(prepared.path),
            parser_schema_version,
            prepared.before.size,
            prepared.before.sha256,
            after.size,
            after.sha256,
            row_count,
            started_at,
            finished_at,
            len(warnings),
        ],
    )
    for warning in warnings:
        connection.execute(
            """
            INSERT INTO metadata.parser_csv_warnings (
                analysis_id,
                artifact_type,
                warning_code,
                column_name,
                affected_row_count,
                message
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            [
                analysis_id,
                warning.artifact_type,
                warning.code,
                warning.column_name,
                warning.affected_row_count,
                warning.message,
            ],
        )


def _record_failed_load(
    connection: duckdb.DuckDBPyConnection,
    *,
    analysis_id: str,
    tool_version: str,
    parser_version: str,
    parser_schema_version: int,
    csv_paths: dict[str, str | Path],
    prepared: dict[str, _PreparedCsv],
    inserted: list[str],
    started_at: datetime,
    error: CsvLoadError,
) -> None:
    finished_at = _utc_now()
    connection.execute("BEGIN TRANSACTION")
    try:
        connection.execute(
            """
            INSERT INTO metadata.analysis_runs (
                analysis_id,
                started_at,
                finished_at,
                status,
                tool_version,
                parser_version,
                error_message
            ) VALUES (?, ?, ?, 'failed', ?, ?, ?)
            """,
            [
                analysis_id,
                started_at,
                finished_at,
                tool_version,
                parser_version,
                str(error),
            ],
        )
        for artifact_type in _ARTIFACT_FILES:
            item = prepared.get(artifact_type)
            if artifact_type == error.artifact_type:
                status = "failed"
                error_stage = error.stage
                error_code = error.error_code
                error_message = str(error)
            elif artifact_type in inserted:
                status = "rolled_back"
                error_stage = "transaction_rollback"
                error_code = "CSV_LOAD_ROLLED_BACK"
                error_message = (
                    f"Rolled back because {error.artifact_type or 'another artifact'} failed"
                )
            else:
                status = "not_attempted"
                error_stage = None
                error_code = None
                error_message = None

            connection.execute(
                """
                INSERT INTO metadata.parser_csv_loads (
                    analysis_id,
                    artifact_type,
                    csv_path,
                    parser_schema_version,
                    size_before,
                    sha256_before,
                    load_status,
                    started_at,
                    finished_at,
                    error_stage,
                    error_code,
                    error_message
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    analysis_id,
                    artifact_type,
                    str(item.path if item is not None else csv_paths[artifact_type]),
                    parser_schema_version,
                    item.before.size if item is not None else None,
                    item.before.sha256 if item is not None else None,
                    status,
                    started_at,
                    finished_at,
                    error_stage,
                    error_code,
                    error_message,
                ],
            )
        connection.execute("COMMIT")
    except Exception:
        connection.execute("ROLLBACK")
        raise


def load_parser_csvs(
    *,
    analysis_id: str,
    analysis_directory: str | Path,
    mft_csv: str | Path,
    usn_csv: str | Path,
    logfile_csv: str | Path,
    tool_version: str,
    parser_version: str,
    parser_schema_version: int = PARSER_SCHEMA_VERSION,
) -> ParserCsvLoadResult:
    """Create one analysis DB and atomically load all three native parser CSVs."""

    if not analysis_id or not analysis_id.strip():
        raise ValueError("analysis_id cannot be empty")
    if not tool_version or not tool_version.strip():
        raise ValueError("tool_version cannot be empty")
    if not parser_version or not parser_version.strip():
        raise ValueError("parser_version cannot be empty")
    if parser_schema_version != PARSER_SCHEMA_VERSION:
        raise ValueError(
            "Unsupported parser_schema_version: "
            f"expected {PARSER_SCHEMA_VERSION}, got {parser_schema_version}"
        )

    output_directory = _analysis_directory(analysis_directory)
    database_path = output_directory / ANALYSIS_DATABASE_FILENAME
    if database_path.exists():
        raise DuplicateAnalysisError(
            "Analysis database already exists and cannot be reused: "
            f"{database_path}"
        )

    csv_paths: dict[str, str | Path] = {
        "mft": mft_csv,
        "usn": usn_csv,
        "logfile": logfile_csv,
    }
    started_at = _utc_now()
    initialize_database(database_path)

    prepared: dict[str, _PreparedCsv] = {}
    inserted: list[str] = []
    row_counts: dict[str, int] = {}
    warnings: list[CsvLoadWarning] = []
    after: dict[str, CsvFingerprint] = {}
    load_error: CsvLoadError | None = None

    with open_database(database_path) as connection:
        connection.execute("SET preserve_insertion_order = true")
        try:
            for artifact_type, path_value in csv_paths.items():
                prepared[artifact_type] = _prepare_csv(
                    connection,
                    path_value,
                    artifact_type,
                )

            seen_paths: dict[Path, str] = {}
            for artifact_type, item in prepared.items():
                duplicate_of = seen_paths.get(item.path)
                if duplicate_of is not None:
                    raise CsvContractError(
                        f"{artifact_type} CSV resolves to the same file as "
                        f"{duplicate_of}: {item.path}",
                        stage="file_validation",
                        artifact_type=artifact_type,
                        csv_path=str(item.path),
                        error_code="CSV_PATHS_NOT_DISTINCT",
                    )
                seen_paths[item.path] = artifact_type

            if connection.execute(
                "SELECT count(*) FROM metadata.analysis_runs WHERE analysis_id = ?",
                [analysis_id],
            ).fetchone()[0]:
                raise DuplicateAnalysisError(
                    f"analysis_id has already been used: {analysis_id}"
                )

            connection.execute("BEGIN TRANSACTION")
            try:
                connection.execute(
                    """
                    INSERT INTO metadata.analysis_runs (
                        analysis_id,
                        started_at,
                        status,
                        tool_version,
                        parser_version
                    ) VALUES (?, ?, 'loading', ?, ?)
                    """,
                    [analysis_id, started_at, tool_version, parser_version],
                )

                for artifact_type, item in prepared.items():
                    row_counts[artifact_type] = _insert_csv(
                        connection,
                        item,
                        analysis_id,
                        started_at,
                    )
                    inserted.append(artifact_type)
                    warnings.extend(
                        _collect_warnings(
                            connection,
                            analysis_id,
                            artifact_type,
                            row_counts[artifact_type],
                        )
                    )

                for artifact_type, item in prepared.items():
                    try:
                        after[artifact_type] = _fingerprint(item.path)
                    except CsvLoadError as error:
                        if error.artifact_type is None:
                            error.artifact_type = artifact_type
                        raise
                    if after[artifact_type] != item.before:
                        raise CsvIntegrityError(
                            f"{artifact_type} CSV changed while it was being loaded: "
                            f"{item.path}",
                            stage="integrity_verification",
                            artifact_type=artifact_type,
                            csv_path=str(item.path),
                            error_code="CSV_INTEGRITY_MISMATCH",
                        )

                finished_at = _utc_now()
                for artifact_type, item in prepared.items():
                    artifact_warnings = [
                        warning
                        for warning in warnings
                        if warning.artifact_type == artifact_type
                    ]
                    _insert_success_metadata(
                        connection,
                        analysis_id=analysis_id,
                        prepared=item,
                        after=after[artifact_type],
                        parser_schema_version=parser_schema_version,
                        row_count=row_counts[artifact_type],
                        started_at=started_at,
                        finished_at=finished_at,
                        warnings=artifact_warnings,
                    )

                connection.execute(
                    """
                    UPDATE metadata.analysis_runs
                    SET status = 'loaded', finished_at = ?
                    WHERE analysis_id = ?
                    """,
                    [finished_at, analysis_id],
                )
                connection.execute("COMMIT")
            except Exception:
                connection.execute("ROLLBACK")
                raise

        except DuplicateAnalysisError:
            raise
        except CsvLoadError as error:
            load_error = error
        except duckdb.Error as error:
            load_error = CsvLoadError(
                f"DuckDB failed while loading parser CSVs: {error}",
                stage="database_insert",
                artifact_type=inserted[-1] if inserted else None,
                error_code="CSV_DATABASE_ERROR",
            )
        except Exception as error:
            load_error = CsvLoadError(
                f"Unexpected parser CSV load failure: {error}",
                stage="database_insert",
                artifact_type=inserted[-1] if inserted else None,
                error_code="CSV_LOAD_UNEXPECTED_ERROR",
            )

        if load_error is not None:
            try:
                _record_failed_load(
                    connection,
                    analysis_id=analysis_id,
                    tool_version=tool_version,
                    parser_version=parser_version,
                    parser_schema_version=parser_schema_version,
                    csv_paths=csv_paths,
                    prepared=prepared,
                    inserted=inserted,
                    started_at=started_at,
                    error=load_error,
                )
            except Exception as metadata_error:
                load_error.add_note(
                    f"Could not record failed load metadata: {metadata_error}"
                )
            raise load_error

    artifacts = tuple(
        ArtifactLoadResult(
            artifact_type=artifact_type,
            csv_path=item.path,
            row_count=row_counts[artifact_type],
            fingerprint=after[artifact_type],
            warning_count=sum(
                warning.artifact_type == artifact_type for warning in warnings
            ),
        )
        for artifact_type, item in prepared.items()
    )
    return ParserCsvLoadResult(
        analysis_id=analysis_id,
        database_path=database_path,
        artifacts=artifacts,
        warnings=tuple(warnings),
    )
