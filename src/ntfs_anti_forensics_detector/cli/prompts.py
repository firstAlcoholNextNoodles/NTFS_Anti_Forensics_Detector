"""Interactive Drag & Drop path collection and confirmation prompts."""

from __future__ import annotations

import os
import shlex
from typing import TextIO

from .sanitization import sanitize_text


class PromptCancelled(Exception):
    """Raised when interactive input ends or the user declines analysis."""


class PromptValueError(ValueError):
    """Raised when a Drag & Drop prompt does not contain one usable path."""


def parse_dropped_path(value: str, *, windows: bool | None = None) -> str:
    """Decode one pasted path without expansion or shell execution."""

    stripped = value.strip()
    if not stripped:
        raise PromptValueError("경로를 입력해야 합니다.")

    is_windows = os.name == "nt" if windows is None else windows
    if is_windows:
        if len(stripped) >= 2 and stripped[0] == stripped[-1] and stripped[0] in {'"', "'"}:
            stripped = stripped[1:-1]
        if not stripped:
            raise PromptValueError("경로를 입력해야 합니다.")
        return stripped

    if stripped[0] in {'"', "'"} or "\\" in stripped:
        try:
            tokens = shlex.split(stripped, comments=False, posix=True)
        except ValueError as error:
            raise PromptValueError(f"경로의 따옴표 또는 이스케이프가 올바르지 않습니다: {error}") from error
        if len(tokens) != 1:
            raise PromptValueError("한 번에 하나의 경로만 입력해야 합니다.")
        return tokens[0]
    return stripped


def _prompt_path(label: str, input_stream: TextIO, output_stream: TextIO) -> str:
    while True:
        output_stream.write(label)
        output_stream.flush()
        value = input_stream.readline()
        if value == "":
            raise PromptCancelled("입력이 종료되었습니다.")
        try:
            return parse_dropped_path(value)
        except PromptValueError as error:
            output_stream.write(f"입력 오류: {sanitize_text(error)}\n")


def collect_paths(input_stream: TextIO, output_stream: TextIO) -> dict[str, str]:
    """Collect the four paths in the fixed interactive order."""

    return {
        "mft": _prompt_path("[1/4] $MFT 경로     > ", input_stream, output_stream),
        "j": _prompt_path("[2/4] $J 경로       > ", input_stream, output_stream),
        "logfile": _prompt_path(
            "[3/4] $LogFile 경로 > ", input_stream, output_stream
        ),
        "output": _prompt_path("[4/4] 출력 경로     > ", input_stream, output_stream),
    }


def confirm_analysis(input_stream: TextIO, output_stream: TextIO) -> bool:
    """Ask the required [Y/n] question until a valid answer is received."""

    while True:
        output_stream.write("분석을 시작하시겠습니까? [Y/n] ")
        output_stream.flush()
        answer = input_stream.readline()
        if answer == "":
            raise PromptCancelled("확인 입력이 종료되었습니다.")
        normalized = answer.strip().casefold()
        if normalized in {"", "y", "yes"}:
            return True
        if normalized in {"n", "no"}:
            return False
        output_stream.write("Y 또는 n으로 입력하세요.\n")
