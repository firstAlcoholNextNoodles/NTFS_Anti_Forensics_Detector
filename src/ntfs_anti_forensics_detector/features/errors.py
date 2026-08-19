"""Feature extraction exceptions."""


class FeatureSpecError(RuntimeError):
    """Raised when a packaged Feature specification is invalid."""


class FeatureExtractionError(RuntimeError):
    """Raised when Feature rows cannot be exported from DuckDB."""

    def __init__(
        self,
        message: str,
        *,
        stage: str,
        technique: str | None = None,
    ) -> None:
        super().__init__(message)
        self.stage = stage
        self.technique = technique
