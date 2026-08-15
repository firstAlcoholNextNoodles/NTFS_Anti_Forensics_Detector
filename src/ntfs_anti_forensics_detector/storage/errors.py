"""Storage-layer exceptions."""


class StorageError(RuntimeError):
    """Base error for DuckDB storage operations."""


class DuckDBVersionError(StorageError):
    """Raised when the runtime DuckDB version does not match the contract."""


class MigrationError(StorageError):
    """Raised when a database migration cannot be validated or applied."""
