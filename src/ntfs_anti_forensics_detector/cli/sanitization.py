"""Terminal-safe text rendering helpers."""

from __future__ import annotations

import unicodedata


def sanitize_text(value: object) -> str:
    """Escape control and formatting characters before terminal output."""

    result: list[str] = []
    for character in str(value):
        if character == "\n":
            result.append("\\n")
        elif character == "\r":
            result.append("\\r")
        elif character == "\t":
            result.append("\\t")
        elif unicodedata.category(character) in {"Cc", "Cf", "Cs"}:
            codepoint = ord(character)
            if codepoint <= 0xFF:
                result.append(f"\\x{codepoint:02x}")
            elif codepoint <= 0xFFFF:
                result.append(f"\\u{codepoint:04x}")
            else:
                result.append(f"\\U{codepoint:08x}")
        else:
            result.append(character)
    return "".join(result)


def display_width(value: str) -> int:
    """Return approximate terminal cells occupied by sanitized Unicode text."""

    width = 0
    for character in value:
        if unicodedata.combining(character):
            continue
        width += 2 if unicodedata.east_asian_width(character) in {"F", "W"} else 1
    return width


def pad_text(value: object, minimum_width: int) -> str:
    """Pad sanitized text to a minimum terminal-cell width."""

    sanitized = sanitize_text(value)
    return sanitized + " " * max(0, minimum_width - display_width(sanitized))


def truncate_text(value: object, maximum_width: int) -> str:
    """Sanitize and truncate text without splitting wide terminal characters."""

    sanitized = sanitize_text(value)
    if maximum_width <= 0:
        return ""
    if display_width(sanitized) <= maximum_width:
        return sanitized
    if maximum_width == 1:
        return "…"

    available = maximum_width - 1
    width = 0
    result: list[str] = []
    for character in sanitized:
        character_width = (
            0
            if unicodedata.combining(character)
            else 2 if unicodedata.east_asian_width(character) in {"F", "W"} else 1
        )
        if width + character_width > available:
            break
        result.append(character)
        width += character_width
    return "".join(result) + "…"
