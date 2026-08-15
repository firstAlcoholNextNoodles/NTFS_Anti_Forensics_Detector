"""Command-line interface package."""

from .main import (
    EXIT_CANCELLED,
    EXIT_FAILURE,
    EXIT_INTEGRITY,
    EXIT_PARTIAL,
    EXIT_SUCCESS,
    EXIT_USAGE,
    build_argument_parser,
    main,
)

__all__ = [
    "EXIT_CANCELLED",
    "EXIT_FAILURE",
    "EXIT_INTEGRITY",
    "EXIT_PARTIAL",
    "EXIT_SUCCESS",
    "EXIT_USAGE",
    "build_argument_parser",
    "main",
]
