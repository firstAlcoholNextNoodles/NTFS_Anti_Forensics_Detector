"""Tests for CLI modes, confirmation, and stable exit codes."""

from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from ntfs_anti_forensics_detector.cli.main import (
    EXIT_CANCELLED,
    EXIT_FAILURE,
    EXIT_SUCCESS,
    EXIT_USAGE,
    main,
)


class TTYStringIO(StringIO):
    def isatty(self) -> bool:
        return True


class NonTTYStringIO(StringIO):
    def isatty(self) -> bool:
        return False


class MainTests(unittest.TestCase):
    def _files(self, root: Path) -> tuple[Path, Path, Path]:
        paths = (root / "$MFT", root / "$J", root / "$LogFile")
        for index, path in enumerate(paths, start=1):
            path.write_bytes(bytes([index]))
        return paths

    def _arguments(
        self, mft: Path, j: Path, logfile: Path, output: Path
    ) -> list[str]:
        return [
            "-o",
            str(output),
            "-j",
            str(j),
            "-m",
            str(mft),
            "-l",
            str(logfile),
        ]

    def test_direct_options_confirm_then_call_injected_analysis(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            mft, j, logfile = self._files(root)
            output_path = root / "output"
            output = StringIO()
            received = []

            def handler(paths, presenter) -> int:
                received.append(paths)
                presenter.show_notice("분석 handler 호출")
                return EXIT_SUCCESS

            result = main(
                self._arguments(mft, j, logfile, output_path),
                input_stream=TTYStringIO("y\n"),
                output_stream=output,
                error_stream=StringIO(),
                analysis_handler=handler,
            )

            self.assertEqual(result, EXIT_SUCCESS)
            self.assertEqual(received[0].mft, mft.resolve())
            self.assertIn("입력 확인", output.getvalue())
            self.assertIn("분석을 시작하시겠습니까?", output.getvalue())

    def test_interactive_mode_collects_four_paths(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            mft, j, logfile = self._files(root)
            output_path = root / "output"
            user_input = TTYStringIO(
                "\n".join(
                    [str(mft), str(j), str(logfile), str(output_path), "y", ""]
                )
            )
            output = StringIO()

            result = main(
                [],
                input_stream=user_input,
                output_stream=output,
                error_stream=StringIO(),
                analysis_handler=lambda paths, presenter: EXIT_SUCCESS,
            )

            self.assertEqual(result, EXIT_SUCCESS)
            self.assertIn("[1/4] $MFT 경로", output.getvalue())
            self.assertIn("[4/4] 출력 경로", output.getvalue())

    def test_partial_options_return_usage_error(self) -> None:
        error = StringIO()

        result = main(
            ["-m", "only-one-path"],
            input_stream=TTYStringIO(),
            output_stream=StringIO(),
            error_stream=error,
        )

        self.assertEqual(result, EXIT_USAGE)
        self.assertIn("모두 지정하거나 모두 생략", error.getvalue())

    def test_non_tty_analysis_is_rejected(self) -> None:
        error = StringIO()

        result = main(
            [],
            input_stream=NonTTYStringIO(),
            output_stream=StringIO(),
            error_stream=error,
        )

        self.assertEqual(result, EXIT_USAGE)
        self.assertIn("TTY", error.getvalue())

    def test_user_decline_returns_cancelled(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            mft, j, logfile = self._files(root)

            result = main(
                self._arguments(mft, j, logfile, root / "output"),
                input_stream=TTYStringIO("n\n"),
                output_stream=StringIO(),
                error_stream=StringIO(),
                analysis_handler=lambda paths, presenter: EXIT_SUCCESS,
            )

            self.assertEqual(result, EXIT_CANCELLED)

    def test_default_runtime_reports_pipeline_not_connected(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            mft, j, logfile = self._files(root)
            error = StringIO()

            result = main(
                self._arguments(mft, j, logfile, root / "output"),
                input_stream=TTYStringIO("y\n"),
                output_stream=StringIO(),
                error_stream=error,
            )

            self.assertEqual(result, EXIT_FAILURE)
            self.assertIn("파이프라인이 아직 연결되지 않았습니다", error.getvalue())

    def test_help_exposes_only_short_path_options(self) -> None:
        help_output = StringIO()
        with redirect_stdout(help_output):
            result = main(["--help"])

        rendered = help_output.getvalue()
        self.assertEqual(result, EXIT_SUCCESS)
        self.assertIn("-m MFT_PATH", rendered)
        self.assertNotIn("--mft", rendered)


if __name__ == "__main__":
    unittest.main()
