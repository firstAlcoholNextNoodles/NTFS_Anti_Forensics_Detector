"""Errors raised while resolving packaged detector model bundles."""

from __future__ import annotations

from pathlib import Path


class ModelBundleError(RuntimeError):
    """A packaged model bundle failed structural or integrity validation."""

    def __init__(
        self,
        message: str,
        *,
        stage: str,
        technique: str | None = None,
        path: str | Path | None = None,
    ) -> None:
        super().__init__(message)
        self.stage = stage
        self.technique = technique
        self.path = str(path) if path is not None else None


class ModelInferenceError(RuntimeError):
    """One detector could not produce trustworthy file-level predictions."""

    def __init__(
        self,
        message: str,
        *,
        stage: str,
        technique: str,
        path: str | Path | None = None,
    ) -> None:
        super().__init__(message)
        self.stage = stage
        self.technique = technique
        self.path = str(path) if path is not None else None
