"""Verified SQLite backup and restore helpers for the Guardian reference store.

These helpers provide atomic file replacement and SQLite integrity checks.
They do not provide encryption, off-device storage, authenticity, rollback
protection, Windows ACL management, or protection from a compromised host.
Stop the Guardian before restoring over its active database.
"""
from __future__ import annotations

import os
import sqlite3
import stat
import tempfile
from pathlib import Path

from guardian.sqlite_repository import (
    _APPLICATION_ID,
    _SCHEMA_VERSION,
    _validate_schema_objects,
)


_REQUIRED_TABLES = frozenset({"guardian_state", "guardian_audit"})


def _validated_path(value: str | Path, label: str) -> Path:
    path = Path(value)
    if not path.is_absolute():
        raise ValueError(f"{label} path must be absolute")
    if path.suffix.lower() not in (".sqlite", ".sqlite3", ".db"):
        raise ValueError(f"{label} path must use .sqlite, .sqlite3 or .db")
    if not path.parent.is_dir():
        raise ValueError(f"{label} parent directory must already exist")

    # Check every existing parent component without following it. Checking
    # only Path.is_symlink() on the leaf misses junctions/symlinks in parents.
    current = Path(path.anchor)
    for component in path.parts[1:-1]:
        current = current / component
        metadata = current.lstat()
        attributes = int(getattr(metadata, "st_file_attributes", 0) or 0)
        if stat.S_ISLNK(metadata.st_mode) or attributes & 0x400:
            raise ValueError(f"{label} parent contains a symbolic link or reparse point")

    # An existing destination can itself be a junction/reparse point on
    # Windows even when pathlib does not report it as a POSIX-style symlink.
    try:
        # lstat also detects dangling links/junctions that exists() follows
        # and may report as absent.
        metadata = path.lstat()
    except FileNotFoundError:
        metadata = None
    if metadata is not None:
        attributes = int(getattr(metadata, "st_file_attributes", 0) or 0)
        if stat.S_ISLNK(metadata.st_mode) or attributes & 0x400:
            raise ValueError(f"{label} path must not be a symbolic link or reparse point")
    return path


def _validate_database(path: Path) -> None:
    if not path.is_file():
        raise ValueError("Guardian database does not exist")
    connection = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
    connection.row_factory = sqlite3.Row
    try:
        result = connection.execute("PRAGMA integrity_check").fetchall()
        if len(result) != 1 or result[0][0] != "ok":
            raise ValueError("Guardian database integrity check failed")
        if connection.execute("PRAGMA application_id").fetchone()[0] != _APPLICATION_ID:
            raise ValueError("Guardian database application_id mismatch")
        if connection.execute("PRAGMA user_version").fetchone()[0] != _SCHEMA_VERSION:
            raise ValueError("Guardian database schema version mismatch")
        tables = frozenset(
            row[0] for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' "
                "AND name NOT LIKE 'sqlite_%'"
            )
        )
        if not _REQUIRED_TABLES.issubset(tables):
            raise ValueError("Guardian database is missing required tables")
        _validate_schema_objects(connection)
    finally:
        connection.close()


def _refuse_stale_sidecars(destination: Path) -> None:
    """Fail closed if SQLite would replay another database's journal.

    A journal or WAL left beside the destination by a crash is applied by SQLite
    to whatever file takes that name next, which corrupts the replacement. The
    files are recovery evidence, so they are reported and never deleted here.
    """
    for suffix in ("-journal", "-wal", "-shm"):
        if os.path.lexists(f"{destination}{suffix}"):
            raise ValueError(
                f"destination has a leftover SQLite {suffix} file; move the "
                "database and that file aside together before retrying"
            )


def _copy_atomically(source: Path, destination: Path) -> Path:
    if source.resolve() == destination.resolve():
        raise ValueError("source and destination must be different files")
    if not source.is_file():
        raise ValueError("source database does not exist")
    if destination.exists() and destination.is_dir():
        raise ValueError("destination must be a file path")

    descriptor, temporary_name = tempfile.mkstemp(
        prefix=".jarvis-sqlite-", suffix=".sqlite", dir=str(destination.parent)
    )
    os.close(descriptor)
    temporary = Path(temporary_name)
    try:
        source_connection = sqlite3.connect(source.as_uri() + "?mode=ro", uri=True)
        target_connection = sqlite3.connect(str(temporary))
        try:
            source_connection.backup(target_connection)
            target_connection.commit()
        finally:
            target_connection.close()
            source_connection.close()
        _validate_database(temporary)
        _refuse_stale_sidecars(destination)
        os.replace(temporary, destination)
        return destination
    finally:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass


def create_verified_backup(
    database_path: str | Path, backup_path: str | Path
) -> Path:
    """Create an integrity-checked point-in-time SQLite backup atomically."""
    source = _validated_path(database_path, "database")
    destination = _validated_path(backup_path, "backup")
    _validate_database(source)
    return _copy_atomically(source, destination)


def restore_verified_backup(
    backup_path: str | Path, database_path: str | Path
) -> Path:
    """Restore a verified backup using same-directory atomic replacement."""
    source = _validated_path(backup_path, "backup")
    destination = _validated_path(database_path, "database")
    _validate_database(source)
    return _copy_atomically(source, destination)
