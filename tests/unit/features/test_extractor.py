"""Tests for detector-specific DuckDB to Parquet Feature extraction."""

from __future__ import annotations

from hashlib import sha256
import math
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import duckdb

from ntfs_anti_forensics_detector.features import (
    IDENTIFIER_COLUMNS,
    WIPING_METADATA_COLUMNS,
    FeatureExtractionError,
    extract_feature_parquets,
    load_feature_spec,
)
from ntfs_anti_forensics_detector.features.udfs import (
    filename_bidi_control_count,
    filename_zero_width_count,
    hex_entropy,
    hex_nonzero_ratio,
    hex_nonzero_run_max,
    hex_pattern_score,
    hex_prefix_nonzero_run,
    hex_prefix_printable_run,
    hex_printable_ratio,
    hex_zero_ratio,
    ntfs_filetime_unix_ns,
)
from ntfs_anti_forensics_detector.storage import initialize_database, open_database


def _si_payload(base_ticks: int) -> str:
    timestamps = b"".join(
        (base_ticks + offset).to_bytes(8, "little")
        for offset in (10, 20, 30, 40)
    )
    return (timestamps + bytes(40)).hex()


class FeatureUdfTests(unittest.TestCase):
    def test_hex_policies_match_the_preprocessing_contract(self) -> None:
        for invalid in (None, "", "0", "not-hex"):
            self.assertIsNone(hex_entropy(invalid))
            self.assertIsNone(hex_zero_ratio(invalid))
            self.assertIsNone(hex_pattern_score(invalid))

        self.assertEqual(hex_entropy("00000000"), 0.0)
        self.assertEqual(hex_zero_ratio("00000000"), 1.0)
        self.assertEqual(hex_nonzero_ratio("00010203"), 0.75)
        self.assertEqual(hex_nonzero_run_max("000102030004"), 3)
        self.assertEqual(hex_prefix_nonzero_run("01020003"), 2)
        self.assertEqual(hex_prefix_printable_run("41420043"), 2)
        self.assertAlmostEqual(hex_printable_ratio("00414201"), 2 / 3)
        self.assertEqual(hex_pattern_score("010201020102"), 1.0)
        self.assertEqual(filename_bidi_control_count("safe\u202efile"), 1)
        self.assertEqual(filename_zero_width_count("a\u200bb\ufeff"), 2)
        filetime_epoch = 116_444_736_000_000_000
        payload = filetime_epoch.to_bytes(8, "little").hex()
        self.assertEqual(ntfs_filetime_unix_ns(payload, 0), 0)


class FeatureExtractionTests(unittest.TestCase):
    def _create_analysis(self, root: Path) -> Path:
        database_path = initialize_database(root / "analysis.duckdb")
        with open_database(database_path) as connection:
            connection.execute(
                """
                INSERT INTO metadata.analysis_runs (
                    analysis_id, status, tool_version
                ) VALUES ('analysis-1', 'loaded', 'test')
                """
            )
            mft_sql = """
                INSERT INTO parsed.mft (
                    analysis_id, source_row_number, entry_number, sequence_number,
                    in_use, is_directory, allocated_size, used_size, attribute_count,
                    slack_hex, attr_attribute_id, attr_type_code, attr_type_name,
                    attr_name, attr_non_resident, attr_size, attr_allocated_size,
                    attr_real_size, attr_data_run_count, attr_resident_data_hex,
                    si_created, si_modified, si_mft_modified, si_accessed,
                    si_file_attributes, fn_parent_entry, fn_namespace, fn_name,
                    fn_created, fn_modified, fn_mft_modified, fn_accessed, fn_flags
                ) VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
            """
            common = (
                "analysis-1", 42, 3, True, False, 1024, 900, 5, "00010203"
            )
            mft_rows = [
                (
                    common[0], 1, *common[1:], 1, 16, "$STANDARD_INFORMATION",
                    None, False, 72, None, None, None, None,
                    "2026-01-01 00:00:00", "2026-01-01 00:00:01",
                    "2026-01-01 00:00:02", "2026-01-01 00:00:03", 6,
                    None, None, None, None, None, None, None, None,
                ),
                (
                    common[0], 2, *common[1:], 2, 48, "$FILE_NAME", None,
                    False, 90, None, None, None, None,
                    None, None, None, None, None, 100, "1", "evidence.txt",
                    "2026-01-01 00:00:01", "2026-01-01 00:00:02",
                    "2026-01-01 00:00:03", "2026-01-01 00:00:04", 4,
                ),
                (
                    common[0], 3, *common[1:], 3, 128, "$DATA", None,
                    False, 4, 4, 4, 0, "00000000",
                    None, None, None, None, None, None, None, None,
                    None, None, None, None, None,
                ),
                (
                    common[0], 4, *common[1:], 4, 128, "$DATA", "secret",
                    False, 4, 4, 4, 0, "00010203",
                    None, None, None, None, None, None, None, None,
                    None, None, None, None, None,
                ),
                (
                    common[0], 5, *common[1:], 5, 224, "$EA", None,
                    False, 44, None, None, None, None,
                    None, None, None, None, None, None, None, None,
                    None, None, None, None, None,
                ),
                (
                    "analysis-1", 6, 43, 1, True, False, 1024, 800, 1,
                    "0000", 1, 48, "$FILE_NAME", None, False, 90,
                    None, None, None, None,
                    "2026-01-01 00:00:00", "2026-01-01 00:00:00",
                    "2026-01-01 00:00:00", "2026-01-01 00:00:00", 0,
                    100, "1", "quiet.txt", "2026-01-01 00:00:00",
                    "2026-01-01 00:00:00", "2026-01-01 00:00:00",
                    "2026-01-01 00:00:00", 0,
                ),
            ]
            connection.executemany(mft_sql, mft_rows)

            connection.executemany(
                """
                INSERT INTO parsed.usn (
                    analysis_id, source_row_number, usn, entry_number,
                    sequence_number, timestamp, reason, reason_names
                ) VALUES (?, ?, ?, 42, 3, ?, ?, ?)
                """,
                [
                    ("analysis-1", 1, 1, "2026-01-01 00:00:01", 256, "FileCreate"),
                    ("analysis-1", 2, 2, "2026-01-01 00:00:02", 32, "NamedDataExtend"),
                    ("analysis-1", 3, 3, "2026-01-01 00:00:03", 32768, "BasicInfoChange"),
                    ("analysis-1", 4, 4, "2026-01-01 00:00:04", 1, "DataOverwrite|Close"),
                    ("analysis-1", 5, 5, "2026-01-01 00:00:05", 512, "FileDelete"),
                    ("analysis-1", 6, 6, "2026-01-01 00:00:06", 32, "NamedDataExtend"),
                ],
            )

            undo_ticks = 133_801_632_000_000_000
            connection.executemany(
                """
                INSERT INTO parsed.logfile (
                    analysis_id, source_row_number, lsn, redo_op, redo_op_name,
                    target_entry, target_sequence, redo_length, undo_length,
                    record_byte_offset, redo_data_hex, undo_data_hex
                ) VALUES (?, ?, ?, ?, ?, 42, 3, ?, ?, ?, ?, ?)
                """,
                [
                    ("analysis-1", 1, 1, 5, "CreateAttribute", 0, 0, 1, None, None),
                    (
                        "analysis-1", 2, 2, 7, "UpdateResidentValue", 72, 72,
                        2, _si_payload(undo_ticks + 10), _si_payload(undo_ticks),
                    ),
                    (
                        "analysis-1", 3, 3, 3, "DeallocateFileRecordSegment",
                        0, 0, 3, None, None,
                    ),
                    ("analysis-1", 4, 4, 6, "DeleteAttribute", 0, 0, 4, None, None),
                ],
            )
        return database_path

    def test_extracts_three_spec_exact_parquets_from_a_read_only_database(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            database_path = self._create_analysis(root)
            before = sha256(database_path.read_bytes()).hexdigest()

            result = extract_feature_parquets(
                database_path=database_path,
                output_directory=root / "features",
                analysis_id="analysis-1",
            )

            self.assertEqual(
                [(item.technique, item.row_count, item.feature_count) for item in result.artifacts],
                [("hiding", 2, 9), ("wiping", 2, 9), ("timestomping", 2, 7)],
            )
            self.assertEqual(sha256(database_path.read_bytes()).hexdigest(), before)

            connection = duckdb.connect()
            try:
                for item in result.artifacts:
                    expected = (
                        *IDENTIFIER_COLUMNS,
                        *load_feature_spec(item.technique).feature_names,
                    )
                    if item.technique == "wiping":
                        expected = (*expected, *WIPING_METADATA_COLUMNS)
                    self.assertEqual(item.columns, expected)
                    self.assertTrue(item.parquet_path.is_file())
                    described = connection.execute(
                        "DESCRIBE SELECT * FROM read_parquet(?)",
                        [str(item.parquet_path)],
                    ).fetchall()
                    types_by_name = {row[0]: row[1] for row in described}
                    for feature_name in load_feature_spec(item.technique).feature_names:
                        self.assertEqual(types_by_name[feature_name], "FLOAT")

                hiding = connection.execute(
                    """
                    SELECT
                        hiding_usn_create_to_ads_delay,
                        hiding_ads_content_entropy,
                        hiding_mft_record_slack_size,
                        hiding_log_attribute_add_count,
                        hiding_ads_total_size,
                        hiding_ea_size,
                        hiding_mft_slack_prefix_printable_run,
                        hiding_attr_hidden,
                        hiding_mft_slack_nonzero_ratio
                    FROM read_parquet(?) WHERE entry_number = 42
                    """,
                    [str(root / "features" / "hiding.parquet")],
                ).fetchone()
                self.assertEqual(
                    hiding,
                    (1.0, 2.0, 124.0, 1.0, 4.0, 44.0, 0.0, 1.0, 0.75),
                )

                no_ads = connection.execute(
                    """
                    SELECT hiding_ads_total_size, hiding_ads_content_entropy
                    FROM read_parquet(?) WHERE entry_number = 43
                    """,
                    [str(root / "features" / "hiding.parquet")],
                ).fetchone()
                self.assertEqual(no_ads, (None, None))

                wiping = connection.execute(
                    """
                    SELECT
                        wiping_usn_close_per_overwrite,
                        usn_target_record_count,
                        wiping_usn_event_span_log_seconds,
                        mft_unnamed_data_allocated_to_real_ratio,
                        logfile_resident_redo_nonzero_pattern_score,
                        logfile_resident_redo_zero_ratio,
                        mft_unnamed_data_run_count,
                        usn_named_data_reason_record_count,
                        cross_usn_log_resident_update_both
                    FROM read_parquet(?) WHERE entry_number = 42
                    """,
                    [str(root / "features" / "wiping.parquet")],
                ).fetchone()
                self.assertEqual(wiping[:2], (1.0, 6.0))
                self.assertAlmostEqual(wiping[2], math.log1p(5.0), places=6)
                self.assertIsNone(wiping[3])
                self.assertAlmostEqual(wiping[4], 4 / 9, places=6)
                self.assertAlmostEqual(wiping[5], 5 / 9, places=6)
                self.assertEqual(wiping[6:], (None, 2.0, 1.0))

                timestomping = connection.execute(
                    """
                    SELECT
                        ts_usn_entry_modified_abs_log_seconds,
                        cross_mft_log_mac_support_count,
                        ts_mft_created_abs_log_seconds,
                        ts_usn_created_abs_log_seconds,
                        ts_usn_modified_abs_log_seconds,
                        log_created_matched_signed_log_seconds,
                        usn_basic_close_same_record_count
                    FROM read_parquet(?) WHERE entry_number = 42
                    """,
                    [str(root / "features" / "timestomping.parquet")],
                ).fetchone()
                self.assertAlmostEqual(timestomping[0], math.log1p(1.0), places=6)
                self.assertEqual(timestomping[1], 3.0)
                self.assertAlmostEqual(timestomping[2], math.log1p(1.0), places=6)
                self.assertAlmostEqual(timestomping[3], math.log1p(3.0), places=6)
                self.assertAlmostEqual(timestomping[4], math.log1p(2.0), places=6)
                self.assertIsNone(timestomping[5])
                self.assertEqual(timestomping[6], 0.0)

                missing = connection.execute(
                    """
                    SELECT
                        usn_target_record_count,
                        logfile_resident_redo_zero_ratio,
                        cross_usn_log_resident_update_both
                    FROM read_parquet(?) WHERE entry_number = 43
                    """,
                    [str(root / "features" / "wiping.parquet")],
                ).fetchone()
                self.assertEqual(missing, (None, None, 0.0))

                wiping_columns = tuple(
                    row[0]
                    for row in connection.execute(
                        "DESCRIBE SELECT * FROM read_parquet(?)",
                        [str(root / "features" / "wiping.parquet")],
                    ).fetchall()
                )
                self.assertEqual(
                    wiping_columns,
                    (
                        *IDENTIFIER_COLUMNS,
                        *load_feature_spec("wiping").feature_names,
                        *WIPING_METADATA_COLUMNS,
                    ),
                )
                self.assertNotIn("label", wiping_columns)
            finally:
                connection.close()

    def test_all_detectors_use_union_candidates(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            database_path = self._create_analysis(root)
            with open_database(database_path) as connection:
                connection.executemany(
                    """
                    INSERT INTO parsed.usn (
                        analysis_id, source_row_number, usn, entry_number,
                        sequence_number, timestamp, reason_names, file_name
                    ) VALUES ('analysis-1', ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            100, 100, 42, 2, "2026-01-01 00:00:10",
                            "DataOverwrite|Close", "wiped.txt",
                        ),
                        (
                            101, 101, 42, 2, "2026-01-01 00:00:11",
                            "FileDelete|Close", "wiped.txt",
                        ),
                        (
                            102, 102, 42, 3, "2026-01-01 00:00:12",
                            "RenameNewName|Close", "latest-evidence.txt",
                        ),
                    ],
                )
                connection.execute(
                    """
                    INSERT INTO parsed.logfile (
                        analysis_id, source_row_number, lsn, redo_op_name,
                        target_entry, target_sequence
                    ) VALUES (
                        'analysis-1', 100, 100,
                        'DeallocateFileRecordSegment', 99, 1
                    )
                    """
                )

            result = extract_feature_parquets(
                database_path=database_path,
                output_directory=root / "features",
                analysis_id="analysis-1",
            )

            self.assertEqual(
                [(item.technique, item.row_count) for item in result.artifacts],
                [("hiding", 4), ("wiping", 4), ("timestomping", 4)],
            )
            connection = duckdb.connect()
            try:
                wiping_path = str(root / "features" / "wiping.parquet")
                reused = connection.execute(
                    """
                    SELECT
                        filename,
                        mft_unnamed_data_allocated_to_real_ratio,
                        wiping_usn_close_per_overwrite,
                        usn_target_record_count,
                        mft_state
                    FROM read_parquet(?)
                    WHERE entry_number = 42 AND sequence_number = 2
                    """,
                    [wiping_path],
                ).fetchone()
                self.assertEqual(reused, ("wiped.txt", None, 1.0, 2.0, "reused"))

                log_only = connection.execute(
                    """
                    SELECT
                        filename,
                        logfile_resident_redo_zero_ratio,
                        usn_target_record_count,
                        mft_state
                    FROM read_parquet(?)
                    WHERE entry_number = 99 AND sequence_number = 1
                    """,
                    [wiping_path],
                ).fetchone()
                self.assertEqual(
                    log_only,
                    ("UNKNOWN_ENTRY_99_SEQ_1", None, None, "missing"),
                )

                hiding_path = str(root / "features" / "hiding.parquet")
                hiding_union_rows = connection.execute(
                    """
                    SELECT
                        entry_number,
                        sequence_number,
                        filename
                    FROM read_parquet(?)
                    WHERE (entry_number = 42 AND sequence_number = 2)
                       OR entry_number = 99
                    ORDER BY entry_number
                    """,
                    [hiding_path],
                ).fetchall()
                self.assertEqual(
                    hiding_union_rows,
                    [
                        (42, 2, "wiped.txt"),
                        (99, 1, "UNKNOWN_ENTRY_99_SEQ_1"),
                    ],
                )

                timestomping_path = str(root / "features" / "timestomping.parquet")
                timestomping_union_rows = connection.execute(
                    """
                    SELECT
                        entry_number,
                        sequence_number,
                        filename
                    FROM read_parquet(?)
                    WHERE (entry_number = 42 AND sequence_number = 2)
                       OR entry_number = 99
                    ORDER BY entry_number
                    """,
                    [timestomping_path],
                ).fetchall()
                self.assertEqual(
                    timestomping_union_rows,
                    [
                        (42, 2, "wiped.txt"),
                        (99, 1, "UNKNOWN_ENTRY_99_SEQ_1"),
                    ],
                )

                metadata_rows = connection.execute(
                    """
                    SELECT
                        entry_number,
                        sequence_number,
                        filename,
                        filename_source,
                        filename_resolved,
                        observed_in_mft,
                        observed_in_usn,
                        observed_in_logfile,
                        mft_state
                    FROM read_parquet(?)
                    WHERE (entry_number = 42 AND sequence_number IN (2, 3))
                       OR entry_number = 99
                    ORDER BY entry_number, sequence_number
                    """,
                    [wiping_path],
                ).fetchall()
                self.assertEqual(
                    metadata_rows,
                    [
                        (42, 2, "wiped.txt", "usn_latest", True, False, True, False, "reused"),
                        (42, 3, "latest-evidence.txt", "usn_latest", True, True, True, True, "active"),
                        (99, 1, "UNKNOWN_ENTRY_99_SEQ_1", "placeholder", False, False, False, True, "missing"),
                    ],
                )
            finally:
                connection.close()

    def test_refuses_to_overwrite_existing_feature_parquets(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            database_path = self._create_analysis(root)
            output_directory = root / "features"
            extract_feature_parquets(
                database_path=database_path,
                output_directory=output_directory,
                analysis_id="analysis-1",
            )

            with self.assertRaises(FeatureExtractionError) as raised:
                extract_feature_parquets(
                    database_path=database_path,
                    output_directory=output_directory,
                    analysis_id="analysis-1",
                )
            self.assertEqual(raised.exception.stage, "output_validation")

    def test_mft_without_rows_produces_schema_only_parquets(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            database_path = initialize_database(root / "analysis.duckdb")
            with open_database(database_path) as connection:
                connection.execute(
                    """
                    INSERT INTO metadata.analysis_runs (
                        analysis_id, status, tool_version
                    ) VALUES ('analysis-1', 'loaded', 'test')
                    """
                )

            result = extract_feature_parquets(
                database_path=database_path,
                output_directory=root / "features",
                analysis_id="analysis-1",
            )

            self.assertEqual([item.row_count for item in result.artifacts], [0, 0, 0])
            for item in result.artifacts:
                expected = (
                    *IDENTIFIER_COLUMNS,
                    *load_feature_spec(item.technique).feature_names,
                )
                if item.technique == "wiping":
                    expected = (*expected, *WIPING_METADATA_COLUMNS)
                self.assertEqual(
                    item.columns,
                    expected,
                )


if __name__ == "__main__":
    unittest.main()
