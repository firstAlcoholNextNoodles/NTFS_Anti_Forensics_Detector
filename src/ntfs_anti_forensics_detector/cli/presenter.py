"""Plain-text CLI rendering independent of analysis implementation."""

from __future__ import annotations

from pathlib import Path
import shutil
from typing import TextIO

from ntfs_anti_forensics_detector.intake import ArtifactPaths
from ntfs_anti_forensics_detector.orchestrator import StageProgress
from ntfs_anti_forensics_detector.detectors import ModelInferenceRunResult

from .sanitization import pad_text, sanitize_text, truncate_text


class ConsolePresenter:
    """Render stable, color-independent terminal output."""

    def __init__(
        self,
        output_stream: TextIO,
        error_stream: TextIO,
        *,
        width: int | None = None,
    ) -> None:
        self.output_stream = output_stream
        self.error_stream = error_stream
        self.width = width or shutil.get_terminal_size(fallback=(100, 24)).columns

    def _output_line(self, value: object = "") -> None:
        self.output_stream.write(truncate_text(value, self.width) + "\n")

    def show_banner(self, version: str) -> None:
        self._output_line(f"NTFS Anti-Forensics Detector {sanitize_text(version)}")

    def show_input_summary(self, paths: ArtifactPaths) -> None:
        self._output_line()
        self._output_line("입력 확인")
        values: tuple[tuple[str, Path], ...] = (
            ("$MFT", paths.mft),
            ("$J", paths.j),
            ("$LogFile", paths.logfile),
            ("Output", paths.output),
        )
        for label, path in values:
            self._output_line(f"    {label:<8} {path}")
        self._output_line()

    def show_progress(
        self, analysis_id: str, progress: tuple[StageProgress, ...]
    ) -> None:
        self._output_line(f"Analysis ID: {analysis_id}")
        self._output_line()
        for item in sorted(progress, key=lambda value: value.stage.value):
            self._output_line(
                f"[{item.stage.value}/7] {pad_text(item.stage.label, 18)} "
                f"{item.status.value}"
            )
            for detail in item.details:
                self._output_line(f"    {detail}")

    def show_notice(self, message: object) -> None:
        self._output_line(message)

    def show_detection_results(self, inference: ModelInferenceRunResult) -> None:
        """Render every successful file-level label and isolated model failures."""

        self._output_line()
        self._output_line("탐지 결과")
        successful = {item.technique: item for item in inference.results}
        failures = {item.technique: item for item in inference.failures}
        for technique in ("hiding", "wiping", "timestomping"):
            result = successful.get(technique)
            if result is not None:
                for row in result.rows:
                    self._output_line(
                        f"{technique.upper()}: entry={row.entry_number} "
                        f"filename={row.filename} {row.label.display}"
                    )
                continue
            failure = failures.get(technique)
            if failure is not None:
                self._output_line(
                    f"{technique.upper()}: FAILED ({failure.stage}) "
                    f"{failure.message}"
                )

    def show_error(self, exit_code: int, message: object) -> None:
        safe_message = sanitize_text(message)
        self.error_stream.write(f"오류 [종료 코드 {exit_code}]: {safe_message}\n")

    def show_cancelled(self, message: object = "사용자가 분석을 취소했습니다.") -> None:
        self.show_error(130, message)
