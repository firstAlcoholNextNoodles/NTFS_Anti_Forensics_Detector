"""DuckDB storage package."""

from .database import (
    EXPECTED_DUCKDB_VERSION,
    get_schema_version,
    initialize_database,
    open_database,
)
from .errors import (
    CsvContractError,
    CsvIntegrityError,
    CsvLoadError,
    DuckDBVersionError,
    DuplicateAnalysisError,
    MigrationError,
    StorageError,
)
from .loader import (
    ANALYSIS_DATABASE_FILENAME,
    PARSER_SCHEMA_VERSION,
    ArtifactLoadResult,
    CsvFingerprint,
    CsvLoadWarning,
    ParserCsvLoadResult,
    load_parser_csvs,
)

__all__ = [
    "EXPECTED_DUCKDB_VERSION",
    "ANALYSIS_DATABASE_FILENAME",
    "PARSER_SCHEMA_VERSION",
    "ArtifactLoadResult",
    "CsvContractError",
    "CsvFingerprint",
    "CsvIntegrityError",
    "CsvLoadError",
    "CsvLoadWarning",
    "DuckDBVersionError",
    "DuplicateAnalysisError",
    "MigrationError",
    "ParserCsvLoadResult",
    "StorageError",
    "get_schema_version",
    "initialize_database",
    "load_parser_csvs",
    "open_database",
]
