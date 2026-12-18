import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote, urlparse

from app.database import DATABASE_URL

DEFAULT_BACKUP_DIR = Path("backups")


class BackupError(Exception):
    """Raised when a database backup or recovery operation fails."""


def get_backup_directory() -> Path:
    configured = os.getenv("ZPLUS_BACKUP_DIR")
    directory = Path(configured) if configured else DEFAULT_BACKUP_DIR
    directory.mkdir(parents=True, exist_ok=True)
    return directory


def get_sqlite_path(database_url: str = DATABASE_URL) -> Path:
    parsed = urlparse(database_url)

    if parsed.scheme != "sqlite":
        raise BackupError("The configured database is not SQLite.")

    if parsed.path in ("", "/:memory:"):
        raise BackupError("In-memory SQLite databases cannot be backed up.")

    raw_path = unquote(parsed.path)

    if raw_path.startswith("/") and len(raw_path) > 2 and raw_path[2] == ":":
        raw_path = raw_path[1:]

    return Path(raw_path).resolve()


def verify_sqlite_database(database_path: Path) -> None:
    if not database_path.is_file() or database_path.stat().st_size == 0:
        raise BackupError("Database file is missing or empty.")

    try:
        uri = database_path.resolve().as_uri() + "?mode=ro"
        with sqlite3.connect(uri, uri=True) as connection:
            result = connection.execute("PRAGMA integrity_check").fetchone()
            if not result or result[0] != "ok":
                raise BackupError("SQLite integrity check failed.")
    except sqlite3.Error as exc:
        raise BackupError("Unable to verify SQLite database.") from exc


def create_sqlite_backup(
    source_path: Path | None = None,
    backup_dir: Path | None = None,
) -> Path:
    source = Path(source_path).resolve() if source_path else get_sqlite_path()

    if not source.is_file():
        raise BackupError("Source database does not exist.")

    destination_dir = Path(backup_dir) if backup_dir else get_backup_directory()
    destination_dir.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    destination = destination_dir / f"zplus-dlp-{timestamp}.sqlite3"

    counter = 1
    while destination.exists():
        destination = destination_dir / (
            f"zplus-dlp-{timestamp}-{counter}.sqlite3"
        )
        counter += 1

    try:
        with sqlite3.connect(source) as source_connection:
            with sqlite3.connect(destination) as backup_connection:
                source_connection.backup(backup_connection)

        verify_sqlite_database(destination)
        return destination
    except (sqlite3.Error, OSError) as exc:
        if destination.exists():
            destination.unlink()
        raise BackupError("SQLite backup creation failed.") from exc


def restore_sqlite_backup(
    backup_path: Path,
    destination_path: Path,
) -> Path:
    backup = Path(backup_path).resolve()
    destination = Path(destination_path).resolve()

    if not backup.is_file():
        raise BackupError("Backup file does not exist.")
    if destination.exists():
        raise BackupError("Restore destination already exists.")
    if backup == destination:
        raise BackupError("Backup and restore paths must be different.")

    verify_sqlite_database(backup)
    destination.parent.mkdir(parents=True, exist_ok=True)

    try:
        with sqlite3.connect(backup) as backup_connection:
            with sqlite3.connect(destination) as restore_connection:
                backup_connection.backup(restore_connection)

        verify_sqlite_database(destination)
        return destination
    except (sqlite3.Error, OSError) as exc:
        if destination.exists():
            destination.unlink()
        raise BackupError("SQLite restore failed.") from exc


def get_retention_days() -> int:
    raw_value = os.getenv("ZPLUS_BACKUP_RETENTION_DAYS", "30")

    try:
        days = int(raw_value)
    except ValueError as exc:
        raise BackupError(
            "Backup retention days must be a positive integer."
        ) from exc

    if days < 1:
        raise BackupError(
            "Backup retention days must be at least one."
        )

    return days


def preview_expired_backups(
    backup_dir: Path | None = None,
    retention_days: int | None = None,
) -> list[Path]:
    from datetime import timedelta

    directory = Path(backup_dir) if backup_dir else get_backup_directory()
    days = retention_days if retention_days is not None else get_retention_days()

    if days < 1:
        raise BackupError("Retention days must be at least one.")

    if not directory.exists():
        return []

    cutoff = datetime.now(timezone.utc).timestamp() - timedelta(
        days=days
    ).total_seconds()

    return sorted(
        path
        for path in directory.glob("zplus-dlp-*.sqlite3")
        if path.is_file() and path.stat().st_mtime < cutoff
    )

def delete_expired_backups(
    backup_dir: Path | None = None,
    retention_days: int | None = None,
) -> list[Path]:
    """Delete expired ZPLUS SQLite backups and return deleted paths."""
    expired_backups = preview_expired_backups(
        backup_dir=backup_dir,
        retention_days=retention_days,
    )

    deleted_backups = []

    for backup_path in expired_backups:
        try:
            backup_path.unlink()
            deleted_backups.append(backup_path)
        except OSError as exc:
            raise BackupError(
                f"Unable to delete expired backup: {backup_path}"
            ) from exc

    return deleted_backups