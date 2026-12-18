

import os

from dotenv import load_dotenv
from sqlalchemy import create_engine, event
from sqlalchemy.orm import DeclarativeBase, sessionmaker

# Load local environment configuration before reading settings.
load_dotenv()

# Use the configured database URL, falling back to local SQLite.
DATABASE_URL = os.getenv(
    "ZPLUS_DATABASE_URL",
    "sqlite:///./zplus_dlp.db",
).strip()

# Use Psycopg 3 when a PostgreSQL URL does not specify a driver.
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace(
        "postgres://",
        "postgresql+psycopg://",
        1,
    )
elif DATABASE_URL.startswith("postgresql://"):
    DATABASE_URL = DATABASE_URL.replace(
        "postgresql://",
        "postgresql+psycopg://",
        1,
    )

is_sqlite = DATABASE_URL.startswith("sqlite")

# SQLite needs this option for the app's request/session model.
connect_args = (
    {"check_same_thread": False}
    if is_sqlite
    else {}
)

# Configure production connection pooling for PostgreSQL.
pool_options = (
    {}
    if is_sqlite
    else {
        "pool_size": 10,
        "max_overflow": 20,
        "pool_timeout": 30,
        "pool_recycle": 1800,
    }
)

engine = create_engine(
    DATABASE_URL,
    connect_args=connect_args,
    pool_pre_ping=True,
    **pool_options,
)

# Enable foreign-key enforcement on every SQLite connection.
if is_sqlite:
    @event.listens_for(engine, "connect")
    def enable_sqlite_foreign_keys(dbapi_connection, connection_record):
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute("PRAGMA foreign_keys=ON")
        finally:
            cursor.close()

SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False,
)


class Base(DeclarativeBase):
    """Base class for all database models."""
    pass


def create_db_and_tables() -> None:
    """Create database tables defined by imported models."""
    Base.metadata.create_all(bind=engine)


def get_db():
    """Provide one database session per API request."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
