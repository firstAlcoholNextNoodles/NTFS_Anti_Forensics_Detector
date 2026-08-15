"""Tests for atomic loading of native parser CSVs."""

from __future__ import annotations

import csv
from pathlib import Path
import re
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import ntfs_anti_forensics_detector.storage.loader as loader_module
from ntfs_anti_forensics_detector.storage import (
    ANALYSIS_DATABASE_FILENAME,
    CsvContractError,
    CsvIntegrityError,
    CsvLoadError,
    DuplicateAnalysisError,
    load_parser_csvs,
    open_database,
)


PROJECT_ROOT = Path(__file__).resolve().parents[3]
PARSER_MAIN = PROJECT_ROOT / "native" / "AdvancedParser" / "src" / "main.rs"
HEADER_PATTERN = re.compile(r'writeln!\(w, "(?P<header>[^"\\]+)"\)\?;')


def _parser_headers() -> dict[str, list[str]]:
    source = PARSER_MAIN.read_text(encoding="utf-8")
    headers: dict[str, list[str]] = {}
    for match in HEADER_PATTERN.finditer(source):
        columns = match.group("header").split(",")
        if columns[0] == "entry_number":
            headers["mft"] = columns
        elif columns[0] == "usn":
            headers["usn"] = columns
        elif columns[0] == "lsn":
            headers["logfile"] = columns
    if set(headers) != {"mft", "usn", "logfile"}:
        raise AssertionError("Could not extract all native parser CSV headers")
    return headers


def _row(header: list[str], **values: str) -> list[str]:
    return [values.get(column, "") for column in header]


def _write_csv(path: Path, header: list[str], rows: list[list[str]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream, lineterminator="\n")
        writer.writerow(header)
        writer.writerows(rows)


class ParserCsvLoaderTests(unittest.TestCase):
    def setUp(self) -> None:
        self.headers = _parser_headers()

    def _create_csvs(
        self,
        root: Path,
        *,
        rows_by_artifact: dict[str, list[list[str]]] | None = None,
    ) -> dict[str, Path]:
        root.mkdir(parents=True)
        rows_by_artifact = rows_by_artifact or {
            "mft": [
                _row(
                    self.headers["mft"],
                    entry_number="42",
                    attr_last_vcn="18446744073709551615",
                    si_created="2026-08-15 18:00:04.1234567",
                    fn_name='\ud55c\uae00, "quoted"\nnext line',
                    attr_attribute_list_json='[{"entry":1}]',
                    det_detail_json='{"attribute_type":48;"invalid":true}',
                )
            ],
            "usn": [
                _row(
                    self.headers["usn"],
                    usn="28184",
                    timestamp="2026-08-15 18:00:05.7654321",
                    file_name="\ud14c\uc2a4\ud2b8.txt",
                )
            ],
            "logfile": [
                _row(
                    self.headers["logfile"],
                    lsn="8443850",
                    redo_op_name="Update, value",
                )
            ],
        }
        paths: dict[str, Path] = {}
        for artifact_type in ("mft", "usn", "logfile"):
            path = root / f"{artifact_type}.csv"
            _write_csv(
                path,
                self.headers[artifact_type],
                rows_by_artifact[artifact_type],
            )
            paths[artifact_type] = path
        return paths

    def _load(self, analysis_directory: Path, paths: dict[str, Path]):
        return load_parser_csvs(
            analysis_id="analysis-1",
            analysis_directory=analysis_directory,
            mft_csv=paths["mft"],
            usn_csv=paths["usn"],
            logfile_csv=paths["logfile"],
            tool_version="test-tool",
            parser_version="test-parser",
        )

    def test_loads_three_csvs_atomically_and_preserves_source_bytes(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            paths = self._create_csvs(root / "csv")
            before = {name: path.read_bytes() for name, path in paths.items()}

            result = self._load(root / "analysis", paths)

            self.assertEqual(
                result.database_path,
                (root / "analysis" / ANALYSIS_DATABASE_FILENAME).resolve(),
            )
            self.assertEqual(
                {item.artifact_type: item.row_count for item in result.artifacts},
                {"mft": 1, "usn": 1, "logfile": 1},
            )
            self.assertEqual(
                [(warning.code, warning.column_name) for warning in result.warnings],
                [("INVALID_JSON", "det_detail_json")],
            )
            self.assertEqual(
                {name: path.read_bytes() for name, path in paths.items()},
                before,
            )

            with open_database(result.database_path, read_only=True) as connection:
                self.assertEqual(
                    connection.execute(
                        "SELECT status FROM metadata.analysis_runs"
                    ).fetchone()[0],
                    "loaded",
                )
                self.assertEqual(
                    connection.execute(
                        """
                        SELECT
                            entry_number,
                            attr_last_vcn,
                            si_created = TIMESTAMP_NS '2026-08-15 18:00:04.1234567',
                            fn_name,
                            det_detail_json,
                            source_row_number
                        FROM parsed.mft
                        """
                    ).fetchone(),
                    (
                        42,
                        18446744073709551615,
                        True,
                        '\ud55c\uae00, "quoted"\nnext line',
                        '{"attribute_type":48;"invalid":true}',
                        1,
                    ),
                )
                self.assertEqual(
                    connection.execute(
                        """
                        SELECT artifact_type, load_status, row_count,
                               sha256_before = sha256_after
                        FROM metadata.parser_csv_loads
                        ORDER BY artifact_type
                        """
                    ).fetchall(),
                    [
                        ("logfile", "success", 1, True),
                        ("mft", "success", 1, True),
                        ("usn", "success", 1, True),
                    ],
                )
                self.assertEqual(
                    connection.execute(
                        """
                        SELECT warning_code, column_name, affected_row_count
                        FROM metadata.parser_csv_warnings
                        """
                    ).fetchall(),
                    [("INVALID_JSON", "det_detail_json", 1)],
                )

    def test_header_only_csvs_succeed_with_warnings(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            paths = self._create_csvs(
                root / "csv",
                rows_by_artifact={"mft": [], "usn": [], "logfile": []},
            )

            result = self._load(root / "analysis", paths)

            self.assertEqual([item.row_count for item in result.artifacts], [0, 0, 0])
            self.assertEqual(
                [(warning.artifact_type, warning.code) for warning in result.warnings],
                [
                    ("mft", "EMPTY_PARSER_RESULT"),
                    ("usn", "EMPTY_PARSER_RESULT"),
                    ("logfile", "EMPTY_PARSER_RESULT"),
                ],
            )
            with open_database(result.database_path, read_only=True) as connection:
                self.assertEqual(
                    connection.execute(
                        "SELECT status FROM metadata.analysis_runs"
                    ).fetchone()[0],
                    "loaded",
                )

    def test_source_row_numbers_follow_csv_record_order(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            rows = {
                "mft": [
                    _row(
                        self.headers["mft"],
                        entry_number="41",
                        fn_name="first\nlogical row",
                    ),
                    _row(
                        self.headers["mft"],
                        entry_number="42",
                        fn_name="second",
                    ),
                ],
                "usn": [_row(self.headers["usn"], usn="1")],
                "logfile": [_row(self.headers["logfile"], lsn="1")],
            }
            paths = self._create_csvs(root / "csv", rows_by_artifact=rows)

            result = self._load(root / "analysis", paths)

            with open_database(result.database_path, read_only=True) as connection:
                self.assertEqual(
                    connection.execute(
                        """
                        SELECT source_row_number, entry_number, fn_name
                        FROM parsed.mft
                        ORDER BY source_row_number
                        """
                    ).fetchall(),
                    [(1, 41, "first\nlogical row"), (2, 42, "second")],
                )

    def test_type_failure_rolls_back_all_parsed_rows_and_records_artifact(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            rows = {
                "mft": [_row(self.headers["mft"], entry_number="42")],
                "usn": [_row(self.headers["usn"], usn="28184")],
                "logfile": [_row(self.headers["logfile"], lsn="not-a-number")],
            }
            paths = self._create_csvs(root / "csv", rows_by_artifact=rows)

            with self.assertRaises(CsvLoadError) as raised:
                self._load(root / "analysis", paths)

            self.assertEqual(raised.exception.artifact_type, "logfile")
            self.assertEqual(raised.exception.stage, "type_conversion")
            database_path = root / "analysis" / ANALYSIS_DATABASE_FILENAME
            with open_database(database_path, read_only=True) as connection:
                for artifact_type in ("mft", "usn", "logfile"):
                    self.assertEqual(
                        connection.execute(
                            f"SELECT count(*) FROM parsed.{artifact_type}"
                        ).fetchone()[0],
                        0,
                    )
                self.assertEqual(
                    connection.execute(
                        "SELECT status FROM metadata.analysis_runs"
                    ).fetchone()[0],
                    "failed",
                )
                self.assertEqual(
                    connection.execute(
                        """
                        SELECT artifact_type, load_status
                        FROM metadata.parser_csv_loads
                        ORDER BY artifact_type
                        """
                    ).fetchall(),
                    [
                        ("logfile", "failed"),
                        ("mft", "rolled_back"),
                        ("usn", "rolled_back"),
                    ],
                )

    def test_rejects_dataset_columns_before_loading(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            paths = self._create_csvs(root / "csv")
            original_header = self.headers["mft"]
            _write_csv(
                paths["mft"],
                ["sample_id", "label", *original_header],
                [["sample-1", "0", *_row(original_header, entry_number="42")]],
            )

            with self.assertRaises(CsvContractError) as raised:
                self._load(root / "analysis", paths)

            self.assertEqual(raised.exception.artifact_type, "mft")
            self.assertEqual(raised.exception.stage, "header_validation")
            database_path = root / "analysis" / ANALYSIS_DATABASE_FILENAME
            with open_database(database_path, read_only=True) as connection:
                self.assertEqual(
                    connection.execute(
                        """
                        SELECT artifact_type, load_status
                        FROM metadata.parser_csv_loads
                        ORDER BY artifact_type
                        """
                    ).fetchall(),
                    [
                        ("logfile", "not_attempted"),
                        ("mft", "failed"),
                        ("usn", "not_attempted"),
                    ],
                )

    def test_integrity_change_rolls_back_all_rows(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            paths = self._create_csvs(root / "csv")
            real_fingerprint = loader_module._fingerprint
            call_count = 0

            def changed_after_load(path: Path):
                nonlocal call_count
                call_count += 1
                fingerprint = real_fingerprint(path)
                if call_count == 4:
                    return loader_module.CsvFingerprint(
                        size=fingerprint.size + 1,
                        sha256=fingerprint.sha256,
                    )
                return fingerprint

            with patch.object(
                loader_module,
                "_fingerprint",
                side_effect=changed_after_load,
            ):
                with self.assertRaises(CsvIntegrityError) as raised:
                    self._load(root / "analysis", paths)

            self.assertEqual(raised.exception.artifact_type, "mft")
            database_path = root / "analysis" / ANALYSIS_DATABASE_FILENAME
            with open_database(database_path, read_only=True) as connection:
                self.assertEqual(
                    sum(
                        connection.execute(
                            f"SELECT count(*) FROM parsed.{artifact_type}"
                        ).fetchone()[0]
                        for artifact_type in ("mft", "usn", "logfile")
                    ),
                    0,
                )

    def test_rejects_reusing_an_existing_analysis_database(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            paths = self._create_csvs(root / "csv")
            analysis_directory = root / "analysis"
            self._load(analysis_directory, paths)

            with self.assertRaises(DuplicateAnalysisError):
                self._load(analysis_directory, paths)

    def test_rejects_unsupported_parser_schema_before_creating_database(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            paths = self._create_csvs(root / "csv")

            with self.assertRaisesRegex(
                ValueError,
                "Unsupported parser_schema_version",
            ):
                load_parser_csvs(
                    analysis_id="analysis-1",
                    analysis_directory=root / "analysis",
                    mft_csv=paths["mft"],
                    usn_csv=paths["usn"],
                    logfile_csv=paths["logfile"],
                    tool_version="test-tool",
                    parser_version="test-parser",
                    parser_schema_version=2,
                )

            self.assertFalse(
                (root / "analysis" / ANALYSIS_DATABASE_FILENAME).exists()
            )


if __name__ == "__main__":
    unittest.main()
