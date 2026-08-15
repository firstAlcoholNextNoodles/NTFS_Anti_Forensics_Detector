"""Tests for terminal control-character sanitization and width handling."""

import unittest

from ntfs_anti_forensics_detector.cli.sanitization import (
    display_width,
    pad_text,
    sanitize_text,
    truncate_text,
)


class SanitizationTests(unittest.TestCase):
    def test_escapes_ansi_and_bidi_control_characters(self) -> None:
        result = sanitize_text("safe\x1b[31m\u202eevil")

        self.assertEqual(result, "safe\\x1b[31m\\u202eevil")

    def test_truncates_wide_characters_to_terminal_width(self) -> None:
        result = truncate_text("가나다라", 5)

        self.assertEqual(result, "가나…")
        self.assertEqual(display_width(result), 5)

    def test_pads_using_terminal_cells_instead_of_character_count(self) -> None:
        padded = pad_text("입력 검증", 12)

        self.assertEqual(display_width(padded), 12)


if __name__ == "__main__":
    unittest.main()
