"""Rust parser binary integration package."""

from .binary import ParserBinary, resolve_bundled_parser, resolve_parser, runtime_target
from .errors import (
    ParserBinaryIntegrityError,
    ParserBinaryNotFoundError,
    ParserError,
    ParserExecutionError,
    ParserInputChangedError,
    ParserInputError,
    ParserOutputError,
    UnsupportedParserPlatformError,
)
from .runner import ArtifactFingerprint, ParserRunResult, run_parser

__all__ = [
    "ArtifactFingerprint",
    "ParserBinary",
    "ParserBinaryIntegrityError",
    "ParserBinaryNotFoundError",
    "ParserError",
    "ParserExecutionError",
    "ParserInputChangedError",
    "ParserInputError",
    "ParserOutputError",
    "ParserRunResult",
    "UnsupportedParserPlatformError",
    "resolve_bundled_parser",
    "resolve_parser",
    "run_parser",
    "runtime_target",
]
