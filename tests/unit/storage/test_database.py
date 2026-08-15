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
                self.assertEqual(get_schema_version(connection), 2)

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
                        ("metadata", "schema_migrations"),
                        ("parsed", "mft"),
                        ("parsed", "usn"),
                        ("parsed", "logfile"),
                    }.issubset(tables)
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
                self.assertEqual(
                    len(connection.execute("PRAGMA table_info('parsed.usn')").fetchall()),
                    34,
                )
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
                self.assertEqual(migration_count, 2)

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

    def test_database_path_cannot_be_a_directory(self) -> None:
        with TemporaryDirectory() as temporary_directory:
            with self.assertRaises(StorageError):
                initialize_database(temporary_directory)


if __name__ == "__main__":
    unittest.main()
