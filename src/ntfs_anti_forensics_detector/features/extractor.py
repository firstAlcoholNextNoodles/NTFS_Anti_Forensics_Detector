"""Read-only DuckDB to detector-specific Parquet Feature extraction."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Final
from uuid import uuid4

import duckdb

from ntfs_anti_forensics_detector.storage import StorageError, open_database

from .errors import FeatureExtractionError, FeatureSpecError
from .queries import FEATURE_QUERIES
from .spec import SUPPORTED_TECHNIQUES, load_feature_spec
from .udfs import register_feature_udfs

IDENTIFIER_COLUMNS: Final = (
    "analysis_id",
    "entry_number",
    "sequence_number",
    "filename",
)
WIPING_METADATA_COLUMNS: Final = (
    "filename_source",
    "filename_resolved",
    "observed_in_mft",
    "observed_in_usn",
    "observed_in_logfile",
    "mft_state",
)


@dataclass(frozen=True, slots=True)
class FeatureParquetResult:
    """One validated detector Feature Parquet."""

    technique: str
    parquet_path: Path
    row_count: int
    feature_count: int
    columns: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class FeatureExtractionResult:
    """Published result of an all-detector Feature extraction."""

    analysis_id: str
    database_path: Path
    output_directory: Path
    artifacts: tuple[FeatureParquetResult, ...]


def _output_directory(path_value: str | Path) -> Path:
    path = Path(path_value).expanduser()
    if path.is_symlink():
        raise FeatureExtractionError(
            f"Feature output directory cannot be a symbolic link: {path}",
            stage="output_validation",
        )
    if path.exists() and not path.is_dir():
        raise FeatureExtractionError(
            f"Feature output path is not a directory: {path}",
            stage="output_validation",
        )
    try:
        path.mkdir(parents=True, exist_ok=True)
        return path.resolve(strict=True)
    except OSError as error:
        raise FeatureExtractionError(
            f"Cannot create Feature output directory {path}: {error}",
            stage="output_validation",
        ) from error


def _quote_string(value: str | Path) -> str:
    return "'" + str(value).replace("'", "''") + "'"


def _validate_analysis(
    connection: duckdb.DuckDBPyConnection,
    analysis_id: str,
) -> None:
    row = connection.execute(
        "SELECT status FROM metadata.analysis_runs WHERE analysis_id = ?",
        [analysis_id],
    ).fetchone()
    if row is None:
        raise FeatureExtractionError(
            f"Unknown analysis_id in DuckDB: {analysis_id}",
            stage="analysis_validation",
        )
    if str(row[0]) != "loaded":
        raise FeatureExtractionError(
            f"Analysis is not ready for Feature extraction: {analysis_id} "
            f"has status {row[0]}",
            stage="analysis_validation",
        )


def _query_columns(
    connection: duckdb.DuckDBPyConnection,
    query: str,
    analysis_id: str,
) -> tuple[str, ...]:
    cursor = connection.execute(
        f"SELECT * FROM ({query}) AS feature_rows LIMIT 0",
        [analysis_id],
    )
    return tuple(str(item[0]) for item in cursor.description)


def _validate_query_contract(
    connection: duckdb.DuckDBPyConnection,
    *,
    technique: str,
    query: str,
    analysis_id: str,
) -> tuple[str, ...]:
    spec = load_feature_spec(technique)
    expected_features = (*IDENTIFIER_COLUMNS, *spec.feature_names)
    expected = (
        (*expected_features, *WIPING_METADATA_COLUMNS)
        if technique == "wiping"
        else expected_features
    )
    actual = _query_columns(connection, query, analysis_id)
    if actual != expected:
        missing = sorted(set(expected) - set(actual))
        unexpected = sorted(set(actual) - set(expected))
        raise FeatureExtractionError(
            f"{technique} Feature query does not match {spec.path.name}: "
            f"missing={missing}, unexpected={unexpected}",
            stage="query_contract_validation",
            technique=technique,
        )
    return expected


def _quoted_columns(columns: tuple[str, ...]) -> str:
    return ", ".join('"' + item.replace('"', '""') + '"' for item in columns)


def _copy_query_to_parquet(
    connection: duckdb.DuckDBPyConnection,
    *,
    query: str,
    analysis_id: str,
    parquet_path: Path,
    columns: tuple[str, ...],
) -> None:
    connection.execute(
        f"COPY (SELECT {_quoted_columns(columns)} FROM ({query}) AS rows) "
        f"TO {_quote_string(parquet_path)} "
        "(FORMAT PARQUET, COMPRESSION ZSTD)",
        [analysis_id],
    )


def _inspect_parquet(
    connection: duckdb.DuckDBPyConnection,
    parquet_path: Path,
) -> tuple[int, tuple[str, ...]]:
    cursor = connection.execute(
        "SELECT * FROM read_parquet(?) LIMIT 0",
        [str(parquet_path)],
    )
    columns = tuple(str(item[0]) for item in cursor.description)
    row_count = int(
        connection.execute(
            "SELECT count(*) FROM read_parquet(?)",
            [str(parquet_path)],
        ).fetchone()[0]
    )
    return row_count, columns


def extract_feature_parquets(
    *,
    database_path: str | Path,
    output_directory: str | Path,
    analysis_id: str,
) -> FeatureExtractionResult:
    """Export Hiding, Wiping, and Timestomping Feature Parquets.

    The analysis DuckDB is opened read-only.  All three Parquets are first
    written to private temporary paths and are published only after their
    schemas have been validated against the packaged CSV specifications.
    Wiping candidate metadata is appended after the specification-defined
    model Features in the same Parquet. Existing output files are never
    overwritten.
    """

    if not analysis_id or not analysis_id.strip():
        raise ValueError("analysis_id cannot be empty")

    destination_directory = _output_directory(output_directory)
    final_paths = {
        technique: destination_directory / f"{technique}.parquet"
        for technique in SUPPORTED_TECHNIQUES
    }
    existing = [path for path in final_paths.values() if path.exists()]
    if existing:
        raise FeatureExtractionError(
            "Feature Parquet already exists and will not be overwritten: "
            + ", ".join(str(path) for path in existing),
            stage="output_validation",
        )

    temporary_paths = {
        technique: destination_directory
        / f".{technique}.{uuid4().hex}.parquet.tmp"
        for technique in SUPPORTED_TECHNIQUES
    }
    staged_results: list[tuple[str, int, tuple[str, ...]]] = []
    published_paths: list[Path] = []

    try:
        with open_database(database_path, read_only=True) as connection:
            _validate_analysis(connection, analysis_id)
            register_feature_udfs(connection)

            for technique in SUPPORTED_TECHNIQUES:
                query = FEATURE_QUERIES[technique]
                try:
                    expected_columns = _validate_query_contract(
                        connection,
                        technique=technique,
                        query=query,
                        analysis_id=analysis_id,
                    )
                    _copy_query_to_parquet(
                        connection,
                        query=query,
                        analysis_id=analysis_id,
                        parquet_path=temporary_paths[technique],
                        columns=expected_columns,
                    )
                    row_count, actual_columns = _inspect_parquet(
                        connection,
                        temporary_paths[technique],
                    )
                except (duckdb.Error, OSError) as error:
                    raise FeatureExtractionError(
                        f"Failed to export {technique} Feature Parquet: {error}",
                        stage="parquet_export",
                        technique=technique,
                    ) from error

                if actual_columns != expected_columns:
                    raise FeatureExtractionError(
                        f"Exported {technique} Parquet schema changed after COPY",
                        stage="parquet_validation",
                        technique=technique,
                    )
                staged_results.append((technique, row_count, actual_columns))

        for technique in SUPPORTED_TECHNIQUES:
            temporary_paths[technique].replace(final_paths[technique])
            published_paths.append(final_paths[technique])
    except (FeatureExtractionError, FeatureSpecError):
        raise
    except (duckdb.Error, StorageError) as error:
        raise FeatureExtractionError(
            f"Cannot read analysis DuckDB for Feature extraction: {error}",
            stage="database_access",
        ) from error
    except OSError as error:
        raise FeatureExtractionError(
            f"Cannot publish Feature Parquets: {error}",
            stage="parquet_publish",
        ) from error
    finally:
        expected_publication_count = len(final_paths)
        for path in (*temporary_paths.values(), *published_paths):
            if (
                path in published_paths
                and len(published_paths) == expected_publication_count
            ):
                continue
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass

    artifacts = tuple(
        FeatureParquetResult(
            technique=technique,
            parquet_path=final_paths[technique],
            row_count=row_count,
            feature_count=len(load_feature_spec(technique).feature_names),
            columns=columns,
        )
        for technique, row_count, columns in staged_results
    )
    return FeatureExtractionResult(
        analysis_id=analysis_id,
        database_path=Path(database_path).expanduser().resolve(),
        output_directory=destination_directory,
        artifacts=artifacts,
    )
