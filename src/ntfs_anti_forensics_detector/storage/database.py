"""DuckDB connection and schema migration management."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import re

import duckdb

from .errors import DuckDBVersionError, MigrationError, StorageError

EXPECTED_DUCKDB_VERSION = "1.5.5"
_MIGRATION_PATTERN = re.compile(r"^(?P<version>\d{3})_(?P<name>[a-z0-9_]+)\.sql$")


@dataclass(frozen=True, slots=True)
class Migration:
    """An immutable SQL migration loaded from the package."""

    version: int
    name: str
    sql: str
    checksum: str


def _database_path(database_path: str | Path) -> Path:
    path = Path(database_path).expanduser()
    if path.exists() and path.is_dir():
        raise StorageError(f"Database path is a directory: {path}")
    return path


def _runtime_version(connection: duckdb.DuckDBPyConnection) -> str:
    version = connection.execute("SELECT version()").fetchone()[0]
    return str(version).removeprefix("v")


def _verify_runtime_version(connection: duckdb.DuckDBPyConnection) -> None:
    actual = _runtime_version(connection)
    if actual != EXPECTED_DUCKDB_VERSION:
        raise DuckDBVersionError(
            "Unsupported DuckDB runtime: "
            f"expected {EXPECTED_DUCKDB_VERSION}, got {actual}"
        )


def _configure_connection(connection: duckdb.DuckDBPyConnection) -> None:
    connection.execute("SET TimeZone = 'UTC'")


@contextmanager
def open_database(
    database_path: str | Path,
    *,
    read_only: bool = False,
) -> Iterator[duckdb.DuckDBPyConnection]:
    """Open a version-checked DuckDB connection and always close it."""

    path = _database_path(database_path)
    if not read_only:
        path.parent.mkdir(parents=True, exist_ok=True)
    elif not path.is_file():
        raise StorageError(f"Read-only database does not exist: {path}")

    try:
        connection = duckdb.connect(database=str(path), read_only=read_only)
    except duckdb.Error as error:
        raise StorageError(f"Failed to open DuckDB database {path}: {error}") from error

    try:
        _verify_runtime_version(connection)
        _configure_connection(connection)
        yield connection
    finally:
        connection.close()


def _load_migrations() -> tuple[Migration, ...]:
    migration_dir = Path(__file__).with_name("migrations")
    migrations: list[Migration] = []
    seen_versions: set[int] = set()

    for path in sorted(migration_dir.glob("*.sql")):
        match = _MIGRATION_PATTERN.fullmatch(path.name)
        if match is None:
            raise MigrationError(f"Invalid migration filename: {path.name}")

        version = int(match.group("version"))
        if version in seen_versions:
            raise MigrationError(f"Duplicate migration version: {version}")
        seen_versions.add(version)

        sql = path.read_text(encoding="utf-8")
        migrations.append(
            Migration(
                version=version,
                name=match.group("name"),
                sql=sql,
                checksum=sha256(sql.encode("utf-8")).hexdigest(),
            )
        )

    if not migrations:
        raise MigrationError("No database migrations were found")
    return tuple(migrations)


def _ensure_migration_table(connection: duckdb.DuckDBPyConnection) -> None:
    connection.execute("CREATE SCHEMA IF NOT EXISTS metadata")
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS metadata.schema_migrations (
            version UINTEGER PRIMARY KEY,
            name VARCHAR NOT NULL,
            checksum VARCHAR NOT NULL,
            applied_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
        """
    )


def _apply_migrations(connection: duckdb.DuckDBPyConnection) -> None:
    _ensure_migration_table(connection)
    applied = {
        int(version): (str(name), str(checksum))
        for version, name, checksum in connection.execute(
            "SELECT version, name, checksum FROM metadata.schema_migrations"
        ).fetchall()
    }

    for migration in _load_migrations():
        if migration.version in applied:
            if applied[migration.version] != (migration.name, migration.checksum):
                raise MigrationError(
                    f"Applied migration {migration.version:03d} does not match its file"
                )
            continue

        connection.execute("BEGIN TRANSACTION")
        try:
            connection.execute(migration.sql)
            connection.execute(
                """
                INSERT INTO metadata.schema_migrations (version, name, checksum)
                VALUES (?, ?, ?)
                """,
                [migration.version, migration.name, migration.checksum],
            )
            connection.execute("COMMIT")
        except Exception as error:
            connection.execute("ROLLBACK")
            raise MigrationError(
                f"Failed to apply migration {migration.version:03d}_{migration.name}: {error}"
            ) from error


def initialize_database(database_path: str | Path) -> Path:
    """Create or upgrade a DuckDB database to the current schema."""

    path = _database_path(database_path)
    with open_database(path) as connection:
        _apply_migrations(connection)
    return path


def get_schema_version(connection: duckdb.DuckDBPyConnection) -> int:
    """Return the latest applied migration version, or zero before initialization."""

    migration_table_exists = connection.execute(
        """
        SELECT count(*)
        FROM information_schema.tables
        WHERE table_schema = 'metadata'
          AND table_name = 'schema_migrations'
        """
    ).fetchone()[0]
    if migration_table_exists == 0:
        return 0

    result = connection.execute(
        "SELECT max(version) FROM metadata.schema_migrations"
    ).fetchone()
    return int(result[0]) if result and result[0] is not None else 0
