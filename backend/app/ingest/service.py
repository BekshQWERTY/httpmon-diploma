"""Загрузка новых строк http.log в базу данных."""
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from ..models import HttpEvent, IngestState
from .follower import FileState, read_new_lines
from .zeek import parse_http_line

BATCH_SIZE = 1000


INSERT_STMT = (
    pg_insert(HttpEvent)
    .on_conflict_do_nothing(constraint="uq_http_events_uid_depth")
    .returning(HttpEvent.id)  # RETURNING отдаёт только реально вставленные строки
)


def insert_events(session: Session, events: list[dict[str, Any]]) -> int:
    """Вставляет события пачками; уже загруженные записи пропускаются. Возвращает число новых.

    Список параметров передаётся отдельно от запроса (executemany): SQLAlchemy компилирует
    запрос один раз и сам собирает многострочные INSERT — это намного быстрее, чем
    строить новый запрос со всеми значениями для каждой пачки.
    """
    inserted = 0
    for start in range(0, len(events), BATCH_SIZE):
        inserted += len(session.execute(INSERT_STMT, events[start: start + BATCH_SIZE]).all())
    return inserted


def _load_state(session: Session, path: str) -> FileState | None:
    row = session.get(IngestState, path)
    return FileState(row.inode, row.offset) if row else None


def _save_state(session: Session, path: str, state: FileState) -> None:
    session.merge(IngestState(path=path, inode=state.inode, offset=state.offset, updated_at=datetime.now(timezone.utc)))


def ingest_new_lines(session: Session, path: str, sensor: str) -> tuple[int, int]:
    """Дочитывает файл до конца и возвращает (прочитано строк, добавлено событий).

    События и новая позиция чтения фиксируются в одной транзакции: при сбое
    между ними ничего не теряется и не дублируется.
    """
    state = _load_state(session, path)
    total_lines = total_inserted = 0
    while True:
        lines, new_state = read_new_lines(path, state)
        if new_state is None:
            break
        events = [e for e in (parse_http_line(line, sensor) for line in lines) if e is not None]
        if events:
            total_inserted += insert_events(session, events)
        if new_state != state:
            _save_state(session, path, new_state)
        session.commit()
        total_lines += len(lines)
        state = new_state
        if not lines:
            break
    return total_lines, total_inserted
