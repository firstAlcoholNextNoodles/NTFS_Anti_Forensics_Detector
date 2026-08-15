"""DuckDB storage package."""

from .database import (
    EXPECTED_DUCKDB_VERSION,
    get_schema_version,
    initialize_database,
    open_database,
)
from .errors import DuckDBVersionError, MigrationError, StorageError

__all__ = [
    "EXPECTED_DUCKDB_VERSION",
    "DuckDBVersionError",
    "MigrationError",
    "StorageError",
    "get_schema_version",
    "initialize_database",
    "open_database",
]
