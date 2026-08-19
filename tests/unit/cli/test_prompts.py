"""Tests for safe interactive path and confirmation parsing."""

from io import StringIO
import unittest

from ntfs_anti_forensics_detector.cli.prompts import (
    confirm_analysis,
    parse_dropped_path,
)


class PromptTests(unittest.TestCase):
    def test_decodes_posix_drag_and_drop_escaping(self) -> None:
        self.assertEqual(
            parse_dropped_path("/evidence/한글\\ 파일", windows=False),
            "/evidence/한글 파일",
        )
        self.assertEqual(
            parse_dropped_path("'/evidence/case 1/$MFT'", windows=False),
            "/evidence/case 1/$MFT",
        )

    def test_does_not_expand_command_substitution_text(self) -> None:
        value = "/evidence/$(touch should-not-run)"
        self.assertEqual(parse_dropped_path(value, windows=False), value)

    def test_decodes_quoted_windows_path_without_touching_backslashes(self) -> None:
        self.assertEqual(
            parse_dropped_path('"C:\\Cases\\Case 1\\$MFT"', windows=True),
            "C:\\Cases\\Case 1\\$MFT",
        )

    def test_confirmation_reprompts_and_accepts_default_yes(self) -> None:
        output = StringIO()
        confirmed = confirm_analysis(StringIO("maybe\n\n"), output)

        self.assertTrue(confirmed)
        self.assertIn("Y 또는 n", output.getvalue())


if __name__ == "__main__":
    unittest.main()
