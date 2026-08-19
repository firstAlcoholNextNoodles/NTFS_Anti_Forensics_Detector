"""Tests for the safe Rust parser subprocess boundary."""

from pathlib import Path
from tempfile import TemporaryDirectory
import textwrap
import unittest

from ntfs_anti_forensics_detector.parsing import (
    ParserExecutionError,
    ParserInputChangedError,
    ParserOutputError,
    run_parser,
)


def _fake_parser(directory: Path, *, mode: str = "success") -> Path:
    path = directory / "fake-parser"
    source = f"""\
#!/usr/bin/env python3
import csv
from pathlib import Path
import sys

mode = {mode!r}
if mode == "failure":
    print("intentional failure", file=sys.stderr)
    raise SystemExit(7)

output = Path(sys.argv[4])
output.mkdir(parents=True, exist_ok=True)
contracts = {{
    "mft.csv": ("entry_number", 64),
    "usn.csv": ("usn", 31),
    "logfile.csv": ("lsn", 41),
}}
for name, (first, count) in contracts.items():
    if mode == "wrong-header" and name == "mft.csv":
        count = 63
    with (output / name).open("w", encoding="utf-8", newline="") as stream:
        csv.writer(stream).writerow([first, *[f"column_{{index}}" for index in range(1, count)]])

if mode == "modify-input":
    Path(sys.argv[1]).write_bytes(b"modified")
"""
    path.write_text(textwrap.dedent(source), encoding="utf-8")
    path.chmod(0o755)
    return path


def _inputs(directory: Path) -> tuple[Path, Path, Path]:
    mft = directory / "MFT $(touch shell-injection)"
    j = directory / "$J"
    logfile = directory / "$LogFile"
    mft.write_bytes(b"mft")
    j.write_bytes(b"journal")
    logfile.write_bytes(b"logfile")
    return mft, j, logfile


class ParserRunnerTests(unittest.TestCase):
    def test_success_publishes_validated_outputs_without_a_shell(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            binary = _fake_parser(root)
            mft, j, logfile = _inputs(root)
            output = root / "parsed"

            result = run_parser(
                mft_path=mft,
                j_path=j,
                logfile_path=logfile,
                output_directory=output,
                binary_path=binary,
            )

            self.assertEqual(result.output_directory, output.resolve())
            self.assertTrue(result.mft_csv.is_file())
            self.assertTrue(result.usn_csv.is_file())
            self.assertTrue(result.logfile_csv.is_file())
            self.assertEqual(result.input_fingerprints["mft"].size, 3)
            self.assertFalse((root / "shell-injection").exists())

    def test_process_failure_does_not_publish_partial_outputs(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            binary = _fake_parser(root, mode="failure")
            mft, j, logfile = _inputs(root)
            output = root / "parsed"

            with self.assertRaisesRegex(ParserExecutionError, "code 7"):
                run_parser(
                    mft_path=mft,
                    j_path=j,
                    logfile_path=logfile,
                    output_directory=output,
                    binary_path=binary,
                )

            self.assertFalse(output.exists())
            self.assertEqual(list(root.glob(".parsed.parser-*")), [])

    def test_invalid_csv_contract_does_not_publish_outputs(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            binary = _fake_parser(root, mode="wrong-header")
            mft, j, logfile = _inputs(root)
            output = root / "parsed"

            with self.assertRaises(ParserOutputError):
                run_parser(
                    mft_path=mft,
                    j_path=j,
                    logfile_path=logfile,
                    output_directory=output,
                    binary_path=binary,
                )

            self.assertFalse(output.exists())

    def test_modified_input_rejects_parser_outputs(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            binary = _fake_parser(root, mode="modify-input")
            mft, j, logfile = _inputs(root)
            output = root / "parsed"

            with self.assertRaises(ParserInputChangedError):
                run_parser(
                    mft_path=mft,
                    j_path=j,
                    logfile_path=logfile,
                    output_directory=output,
                    binary_path=binary,
                )

            self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
