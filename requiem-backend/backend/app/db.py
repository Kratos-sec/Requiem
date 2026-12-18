from pathlib import Path

from sqlalchemy import create_engine, event
from sqlalchemy.engine import URL
from sqlalchemy.orm import declarative_base, sessionmaker

BASE_DIR = Path(__file__).resolve().parent
database_path = BASE_DIR / "requiem.db"
legacy_database_path = BASE_DIR / "qshield.db"
# Open existing data on upgrades, including any WAL at its original path.
if not database_path.exists() and legacy_database_path.is_file():
    database_path = legacy_database_path
SQLALCHEMY_DATABASE_URL = URL.create("sqlite", database=str(database_path))

# SQLite needs relaxed thread checks for FastAPI background workers, and a
# longer busy timeout helps concurrent readers/writers wait instead of failing
# immediately with "database is locked".
engine = create_engine(
    SQLALCHEMY_DATABASE_URL,
    connect_args={
        "check_same_thread": False,
        "timeout": 30,
    },
    pool_pre_ping=True,
)


@event.listens_for(engine, "connect")
def _set_sqlite_pragmas(dbapi_connection, connection_record) -> None:
    """Enable WAL mode and a longer busy timeout for safer concurrent access."""
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA journal_mode=WAL;")
    cursor.execute("PRAGMA synchronous=NORMAL;")
    cursor.execute("PRAGMA busy_timeout=30000;")
    cursor.execute("PRAGMA foreign_keys=ON;")
    cursor.close()


SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    expire_on_commit=False,
    bind=engine,
)

Base = declarative_base()

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
