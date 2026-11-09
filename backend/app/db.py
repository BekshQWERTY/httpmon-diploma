"""Подключение к PostgreSQL и создание схемы."""
import time
from collections.abc import Iterator

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from . import config


class Base(DeclarativeBase):
    pass


engine = create_engine(config.DATABASE_URL, pool_pre_ping=True)
SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)

# API и загрузчик стартуют одновременно; блокировка не даёт им создавать таблицы параллельно.
SCHEMA_LOCK_ID = 7_340_001


def get_session() -> Iterator[Session]:
    with SessionLocal() as session:
        yield session


def wait_for_db(bind: Engine = engine, timeout: float = 60) -> None:
    deadline = time.monotonic() + timeout
    while True:
        try:
            with bind.connect() as conn:
                conn.execute(text("SELECT 1"))
            return
        except OperationalError:
            if time.monotonic() > deadline:
                raise
            time.sleep(1)


def init_db(bind: Engine = engine) -> None:
    from . import models  # noqa: F401  (регистрирует модели в metadata)

    with bind.begin() as conn:
        if conn.dialect.name == "postgresql":
            conn.execute(text("SELECT pg_advisory_xact_lock(:id)"), {"id": SCHEMA_LOCK_ID})
        Base.metadata.create_all(conn)
        # Миграции для баз, созданных предыдущими версиями (create_all не меняет существующие таблицы)
        if conn.dialect.name == "postgresql":
            conn.execute(text("ALTER TABLE users ADD COLUMN IF NOT EXISTS token_version INTEGER NOT NULL DEFAULT 0"))
            conn.execute(text("ALTER TABLE ingest_state ADD COLUMN IF NOT EXISTS head VARCHAR(64)"))
