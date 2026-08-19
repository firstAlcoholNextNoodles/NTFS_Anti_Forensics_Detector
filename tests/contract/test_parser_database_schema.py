"""Contract tests between Rust parser CSV headers and DuckDB tables."""

from pathlib import Path
import re
from tempfile import TemporaryDirectory
import unittest

from ntfs_anti_forensics_detector.storage import initialize_database, open_database


PROJECT_ROOT = Path(__file__).resolve().parents[2]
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
    return headers


class ParserDatabaseSchemaContractTests(unittest.TestCase):
    def test_parser_headers_match_parsed_tables(self) -> None:
        headers = _parser_headers()
        self.assertEqual(set(headers), {"mft", "usn", "logfile"})

        with TemporaryDirectory() as temporary_directory:
            database_path = Path(temporary_directory) / "analysis.duckdb"
            initialize_database(database_path)

            with open_database(database_path, read_only=True) as connection:
                for table_name, parser_columns in headers.items():
                    table_columns = [
                        row[1]
                        for row in connection.execute(
                            f"PRAGMA table_info('parsed.{table_name}')"
                        ).fetchall()
                    ]
                    self.assertEqual(
                        table_columns[2:-1],
                        parser_columns,
                        msg=f"Parser and DuckDB schema differ for {table_name}",
                    )


if __name__ == "__main__":
    unittest.main()
