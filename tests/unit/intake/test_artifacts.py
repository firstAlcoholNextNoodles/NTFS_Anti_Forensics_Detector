"""Tests for CLI artifact path validation."""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from ntfs_anti_forensics_detector.intake import (
    ArtifactValidationError,
    validate_artifact_paths,
)


class ArtifactPathTests(unittest.TestCase):
    def _files(self, root: Path) -> tuple[Path, Path, Path]:
        paths = (root / "$MFT", root / "$J", root / "$LogFile")
        for index, path in enumerate(paths, start=1):
            path.write_bytes(bytes([index]))
        return paths

    def test_validates_three_distinct_nonempty_inputs(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            mft, j, logfile = self._files(root)

            result = validate_artifact_paths(
                mft=mft,
                j=j,
                logfile=logfile,
                output=root / "output",
            )

            self.assertEqual(result.mft, mft.resolve())
            self.assertEqual(result.output, (root / "output").resolve())

    def test_rejects_duplicate_inputs(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            mft, _, logfile = self._files(root)

            with self.assertRaisesRegex(ArtifactValidationError, "서로 다른"):
                validate_artifact_paths(
                    mft=mft,
                    j=mft,
                    logfile=logfile,
                    output=root / "output",
                )

    def test_accepts_existing_output_root(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            mft, j, logfile = self._files(root)
            output = root / "output"
            output.mkdir()

            result = validate_artifact_paths(
                mft=mft,
                j=j,
                logfile=logfile,
                output=output,
            )

            self.assertEqual(result.output, output.resolve())

    def test_rejects_output_root_that_is_a_file(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            mft, j, logfile = self._files(root)
            output = root / "output"
            output.write_text("not a directory", encoding="utf-8")

            with self.assertRaisesRegex(ArtifactValidationError, "디렉터리가 아닙"):
                validate_artifact_paths(
                    mft=mft,
                    j=j,
                    logfile=logfile,
                    output=output,
                )


if __name__ == "__main__":
    unittest.main()
