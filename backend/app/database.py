import os
from pathlib import Path
from sqlalchemy import create_engine, event
from sqlalchemy.engine import URL
from sqlalchemy.orm import DeclarativeBase, sessionmaker

BASE_DIR = Path(__file__).resolve().parent.parent


def resolve_data_dir() -> Path:
    configured = os.getenv("SENTINEL_DATA_DIR", "").strip()
    if configured:
        return Path(configured).expanduser().resolve()
    return BASE_DIR / "data"


def database_url_for(data_dir: Path) -> URL:
    return URL.create("sqlite", database=str(data_dir / "sentinel.db"))


DATA_DIR = resolve_data_dir()
DATABASE_URL = database_url_for(DATA_DIR)

engine = create_engine(
    DATABASE_URL,
    hide_parameters=True,
    connect_args={"check_same_thread": False}
)


@event.listens_for(engine, "connect")
def enable_foreign_keys(connection, _):
    connection.execute("PRAGMA foreign_keys = ON")


SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    expire_on_commit=False
)


class Base(DeclarativeBase):
    pass


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
