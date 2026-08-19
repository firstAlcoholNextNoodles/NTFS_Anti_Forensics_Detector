"""Tests for DuckDB initialization and schema migrations."""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from ntfs_anti_forensics_detector.storage import (
    EXPECTED_DUCKDB_VERSION,
    StorageError,
    get_schema_version,
    initialize_database,
    open_database,
)


class DatabaseInitializationTests(unittest.TestCase):
    def test_schema_version_is_zero_before_initialization(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            database_path = Path(temporary_directory) / "analysis.duckdb"

            with open_database(database_path) as connection:
                self.assertEqual(get_schema_version(connection), 0)

    def test_initialization_creates_expected_schema(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            database_path = Path(temporary_directory) / "analysis.duckdb"

            self.assertEqual(initialize_database(database_path), database_path)
            self.assertTrue(database_path.is_file())

            with open_database(database_path, read_only=True) as connection:
                self.assertEqual(
                    connection.execute("SELECT version()").fetchone()[0],
                    f"v{EXPECTED_DUCKDB_VERSION}",
                )
                self.assertEqual(get_schema_version(connection), 5)

                tables = {
                    (schema_name, table_name)
                    for schema_name, table_name in connection.execute(
                        """
                        SELECT table_schema, table_name
                        FROM information_schema.tables
                        WHERE table_schema IN ('metadata', 'parsed')
                        """
                    ).fetchall()
                }
                self.assertTrue(
                    {
                        ("metadata", "analysis_runs"),
                        ("metadata", "input_artifacts"),
                        ("metadata", "parser_csv_loads"),
                        ("metadata", "parser_csv_warnings"),
                        ("metadata", "schema_migrations"),
                        ("parsed", "mft"),
                        ("parsed", "usn"),
                        ("parsed", "logfile"),
                    }.issubset(tables)
                )
                analysis_run_columns = {
                    row[1]
                    for row in connection.execute(
                        "PRAGMA table_info('metadata.analysis_runs')"
                    ).fetchall()
                }
                self.assertTrue(
                    {
                        "pipeline_status",
                        "pipeline_stage",
                        "pipeline_started_at",
                        "pipeline_finished_at",
                        "result_csv_path",
                        "model_success_count",
                        "model_failure_count",
                        "pipeline_error_message",
                    }.issubset(analysis_run_columns)
                )

                indexes = {
                    row[0]
                    for row in connection.execute(
                        """
                        SELECT index_name
                        FROM duckdb_indexes()
                        WHERE schema_name = 'parsed'
                        """
                    ).fetchall()
                }
                self.assertTrue(
                    {
                        "idx_mft_analysis_entry",
                        "idx_usn_analysis_usn",
                        "idx_logfile_analysis_offset",
                    }.issubset(indexes)
                )

                self.assertEqual(
                    len(connection.execute("PRAGMA table_info('parsed.mft')").fetchall()),
                    67,
                )
                mft_columns = {
                    row[1]: row[2]
                    for row in connection.execute(
                        "PRAGMA table_info('parsed.mft')"
                    ).fetchall()
                }
                self.assertEqual(mft_columns["attr_attribute_list_json"], "VARCHAR")
                self.assertEqual(mft_columns["attr_last_vcn"], "UBIGINT")
                for column_name in (
                    "si_created",
                    "si_modified",
                    "si_mft_modified",
                    "si_accessed",
                    "fn_created",
                    "fn_modified",
                    "fn_mft_modified",
                    "fn_accessed",
                ):
                    self.assertEqual(mft_columns[column_name], "TIMESTAMP_NS")
                self.assertEqual(
                    len(connection.execute("PRAGMA table_info('parsed.usn')").fetchall()),
                    34,
                )
                usn_columns = {
                    row[1]: row[2]
                    for row in connection.execute(
                        "PRAGMA table_info('parsed.usn')"
                    ).fetchall()
                }
                self.assertEqual(usn_columns["timestamp"], "TIMESTAMP_NS")
                for column_name in (
                    "v3_entry_number",
                    "v3_sequence_number",
                    "remaining_extents",
                    "number_of_extents",
                    "extent_size",
                    "ext_extent_index",
                    "ext_offset",
                    "ext_length",
                ):
                    self.assertEqual(usn_columns[column_name], "VARCHAR")
                self.assertEqual(
                    len(connection.execute("PRAGMA table_info('parsed.logfile')").fetchall()),
                    44,
                )

    def test_initialization_is_idempotent(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            database_path = Path(temporary_directory) / "analysis.duckdb"

            initialize_database(database_path)
            initialize_database(database_path)

            with open_database(database_path, read_only=True) as connection:
                migration_count = connection.execute(
                    "SELECT count(*) FROM metadata.schema_migrations"
                ).fetchone()[0]
                self.assertEqual(migration_count, 5)

    def test_attribute_list_migration_preserves_existing_mft_rows(self) -> None:
        project_root = Path(__file__).resolve().parents[3]
        migration_directory = (
            project_root
            / "src"
            / "ntfs_anti_forensics_detector"
            / "storage"
            / "migrations"
        )

        with TemporaryDirectory() as temporary_directory:
            database_path = Path(temporary_directory) / "analysis.duckdb"

            with open_database(database_path) as connection:
                connection.execute("CREATE SCHEMA metadata")
                connection.execute(
                    (migration_directory / "001_initial_schema.sql").read_text(
                        encoding="utf-8"
                    )
                )
                connection.execute(
                    """
                    INSERT INTO metadata.analysis_runs (
                        analysis_id, status, tool_version
                    ) VALUES ('analysis-1', 'running', 'test')
                    """
                )
                connection.execute(
                    """
                    INSERT INTO parsed.mft (
                        analysis_id, source_row_number, entry_number
                    ) VALUES ('analysis-1', 1, 42)
                    """
                )

                connection.execute(
                    (
                        migration_directory
                        / "002_add_mft_attribute_list_json.sql"
                    ).read_text(encoding="utf-8")
                )

                self.assertEqual(
                    connection.execute(
                        """
                        SELECT entry_number, attr_attribute_list_json
                        FROM parsed.mft
                        """
                    ).fetchall(),
                    [(42, None)],
                )

    def test_type_alignment_migration_preserves_existing_rows(self) -> None:
        project_root = Path(__file__).resolve().parents[3]
        migration_directory = (
            project_root
            / "src"
            / "ntfs_anti_forensics_detector"
            / "storage"
            / "migrations"
        )

        with TemporaryDirectory() as temporary_directory:
            database_path = Path(temporary_directory) / "analysis.duckdb"

            with open_database(database_path) as connection:
                connection.execute("CREATE SCHEMA metadata")
                for migration_name in (
                    "001_initial_schema.sql",
                    "002_add_mft_attribute_list_json.sql",
                ):
                    connection.execute(
                        (migration_directory / migration_name).read_text(
                            encoding="utf-8"
                        )
                    )

                connection.execute(
                    """
                    INSERT INTO parsed.mft (
                        analysis_id,
                        source_row_number,
                        entry_number,
                        attr_last_vcn,
                        si_created,
                        si_modified
                    ) VALUES (
                        'analysis-1',
                        1,
                        42,
                        18446744073709551615,
                        '2026-08-15 18:00:04.1234567',
                        ''
                    )
                    """
                )
                connection.execute(
                    """
                    INSERT INTO parsed.usn (
                        analysis_id,
                        source_row_number,
                        usn,
                        timestamp,
                        v3_entry_number,
                        v3_sequence_number,
                        remaining_extents,
                        number_of_extents,
                        extent_size,
                        ext_extent_index,
                        ext_offset,
                        ext_length
                    ) VALUES (
                        'analysis-1',
                        1,
                        28184,
                        '2026-08-15 18:00:05.7654321',
                        123,
                        4,
                        5,
                        6,
                        7,
                        8,
                        9,
                        10
                    )
                    """
                )

                connection.execute(
                    (
                        migration_directory / "003_align_parser_column_types.sql"
                    ).read_text(encoding="utf-8")
                )

                mft_row = connection.execute(
                    """
                    SELECT
                        entry_number,
                        attr_last_vcn,
                        si_created = TIMESTAMP_NS '2026-08-15 18:00:04.1234567',
                        si_modified
                    FROM parsed.mft
                    """
                ).fetchone()
                self.assertEqual(
                    mft_row,
                    (42, 18446744073709551615, True, None),
                )

                usn_row = connection.execute(
                    """
                    SELECT
                        usn,
                        timestamp = TIMESTAMP_NS '2026-08-15 18:00:05.7654321',
                        v3_entry_number,
                        v3_sequence_number,
                        remaining_extents,
                        number_of_extents,
                        extent_size,
                        ext_extent_index,
                        ext_offset,
                        ext_length
                    FROM parsed.usn
                    """
                ).fetchone()
                self.assertEqual(
                    usn_row,
                    (28184, True, "123", "4", "5", "6", "7", "8", "9", "10"),
                )

    def test_database_path_cannot_be_a_directory(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            with self.assertRaises(StorageError):
                initialize_database(temporary_directory)


if __name__ == "__main__":
    unittest.main()
