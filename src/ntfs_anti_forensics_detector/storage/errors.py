"""Storage-layer exceptions."""


class StorageError(RuntimeError):
    """Base error for DuckDB storage operations."""


class DuckDBVersionError(StorageError):
    """Raised when the runtime DuckDB version does not match the contract."""


class MigrationError(StorageError):
    """Raised when a database migration cannot be validated or applied."""


class CsvLoadError(StorageError):
    """Raised when a parser CSV cannot be validated or loaded atomically."""

    def __init__(
        self,
        message: str,
        *,
        stage: str,
        artifact_type: str | None = None,
        csv_path: str | None = None,
        error_code: str = "CSV_LOAD_FAILED",
    ) -> None:
        super().__init__(message)
        self.stage = stage
        self.artifact_type = artifact_type
        self.csv_path = csv_path
        self.error_code = error_code


class CsvContractError(CsvLoadError):
    """Raised when a CSV file does not match the native parser contract."""


class CsvIntegrityError(CsvLoadError):
    """Raised when a parser CSV changes while it is being loaded."""


class DuplicateAnalysisError(StorageError):
    """Raised when an analysis database or analysis ID would be reused."""
