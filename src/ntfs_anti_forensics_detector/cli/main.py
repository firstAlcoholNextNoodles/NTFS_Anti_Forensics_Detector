"""Command-line entry point for the UI-only implementation."""

from __future__ import annotations

import argparse
from collections.abc import Callable, Sequence
import sys
from typing import TextIO

from ntfs_anti_forensics_detector import __version__
from ntfs_anti_forensics_detector.intake import (
    ArtifactPaths,
    ArtifactValidationError,
    validate_artifact_paths,
)

from .presenter import ConsolePresenter
from .prompts import PromptCancelled, collect_paths, confirm_analysis

EXIT_SUCCESS = 0
EXIT_FAILURE = 1
EXIT_USAGE = 2
EXIT_PARTIAL = 3
EXIT_INTEGRITY = 4
EXIT_CANCELLED = 130

AnalysisHandler = Callable[[ArtifactPaths, ConsolePresenter], int]


def build_argument_parser() -> argparse.ArgumentParser:
    """Build the short-option-only CLI parser defined by REQUIREMENTS.md."""

    parser = argparse.ArgumentParser(
        prog="ntfs-af",
        description="NTFS 안티포렌식 탐지 도구",
        add_help=False,
    )
    parser.add_argument("--help", action="help", help="도움말을 출력하고 종료합니다.")
    parser.add_argument("-m", metavar="MFT_PATH", help="$MFT 파일 경로")
    parser.add_argument("-j", metavar="J_PATH", help="$J 파일 경로")
    parser.add_argument("-l", metavar="LOGFILE_PATH", help="$LogFile 파일 경로")
    parser.add_argument("-o", metavar="OUTPUT_PATH", help="출력 디렉터리 경로")
    return parser


def _is_tty(stream: TextIO) -> bool:
    try:
        return bool(stream.isatty())
    except (AttributeError, OSError):
        return False


def _argument_values(namespace: argparse.Namespace) -> dict[str, str] | None:
    values = {
        "mft": namespace.m,
        "j": namespace.j,
        "logfile": namespace.l,
        "output": namespace.o,
    }
    provided = [value is not None for value in values.values()]
    if any(provided) and not all(provided):
        return None
    return values if all(provided) else {}


def main(
    argv: Sequence[str] | None = None,
    *,
    input_stream: TextIO | None = None,
    output_stream: TextIO | None = None,
    error_stream: TextIO | None = None,
    analysis_handler: AnalysisHandler | None = None,
) -> int:
    """Run the CLI UI. Analysis remains injectable until orchestration is connected."""

    stdin = input_stream or sys.stdin
    stdout = output_stream or sys.stdout
    stderr = error_stream or sys.stderr
    presenter = ConsolePresenter(stdout, stderr)

    parser = build_argument_parser()
    try:
        arguments = parser.parse_args(argv)
    except SystemExit as error:
        return int(error.code or 0)

    values = _argument_values(arguments)
    if values is None:
        presenter.show_error(
            EXIT_USAGE,
            "-m, -j, -l, -o 옵션은 모두 지정하거나 모두 생략해야 합니다.",
        )
        return EXIT_USAGE

    if not _is_tty(stdin):
        presenter.show_error(
            EXIT_USAGE,
            "경로 입력과 분석 확인에는 대화형 TTY가 필요합니다.",
        )
        return EXIT_USAGE

    presenter.show_banner(__version__)
    try:
        if not values:
            stdout.write("\n분석할 파일을 터미널로 끌어다 놓으세요.\n\n")
            values = collect_paths(stdin, stdout)

        paths = validate_artifact_paths(**values)
        presenter.show_input_summary(paths)
        if not confirm_analysis(stdin, stdout):
            presenter.show_cancelled()
            return EXIT_CANCELLED

        if analysis_handler is None:
            presenter.show_error(
                EXIT_FAILURE,
                "분석 파이프라인이 아직 연결되지 않았습니다.",
            )
            return EXIT_FAILURE

        result = analysis_handler(paths, presenter)
        return int(result)
    except ArtifactValidationError as error:
        presenter.show_error(EXIT_USAGE, error)
        return EXIT_USAGE
    except PromptCancelled as error:
        presenter.show_cancelled(error)
        return EXIT_CANCELLED
    except KeyboardInterrupt:
        presenter.show_cancelled()
        return EXIT_CANCELLED
    except Exception as error:
        presenter.show_error(EXIT_FAILURE, error)
        return EXIT_FAILURE


if __name__ == "__main__":
    raise SystemExit(main())
