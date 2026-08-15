"""Errors raised by the bundled Rust parser integration."""


class ParserError(RuntimeError):
    """Base error for parser binary discovery and execution."""


class UnsupportedParserPlatformError(ParserError):
    """Raised when no bundled parser target exists for the current platform."""


class ParserBinaryNotFoundError(ParserError):
    """Raised when the parser binary or its manifest is missing."""


class ParserBinaryIntegrityError(ParserError):
    """Raised when parser bundle metadata or its SHA-256 is invalid."""


class ParserInputError(ParserError):
    """Raised when one of the three required parser inputs is invalid."""


class ParserInputChangedError(ParserError):
    """Raised when an input artifact changes while parsing."""


class ParserExecutionError(ParserError):
    """Raised when the parser process fails or exceeds its timeout."""


class ParserOutputError(ParserError):
    """Raised when parser output does not satisfy the CSV contract."""
