"""Загрузка новых строк http.log в базу данных."""
import logging
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import DBAPIError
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
        batch = events[start: start + BATCH_SIZE]
        try:
            with session.begin_nested():  # SAVEPOINT: ошибка откатывает только эту пачку
                inserted += len(session.execute(INSERT_STMT, batch).all())
        except DBAPIError:
            inserted += _insert_one_by_one(session, batch)
    return inserted


log = logging.getLogger("ingest")


def _insert_one_by_one(session: Session, batch: list[dict[str, Any]]) -> int:
    """Запасной путь: если пачку отвергла БД, вставляем по одной и пропускаем «ядовитые» записи.

    Без этого одна запись, которую не принимает PostgreSQL, роняла бы загрузчик,
    он перезапускался бы на той же строке — и мониторинг останавливался навсегда.
    """
    inserted = skipped = 0
    for event in batch:
        try:
            with session.begin_nested():
                inserted += len(session.execute(INSERT_STMT, [event]).all())
        except DBAPIError as err:
            skipped += 1
            log.warning("запись пропущена (uid=%s): %s", event.get("uid"), str(err.orig).splitlines()[0][:200])
    if skipped:
        log.warning("в пачке пропущено записей: %d", skipped)
    return inserted


def _load_state(session: Session, path: str) -> FileState | None:
    row = session.get(IngestState, path)
    return FileState(row.inode, row.offset, row.head or "") if row else None


def _save_state(session: Session, path: str, state: FileState) -> None:
    session.merge(IngestState(path=path, inode=state.inode, offset=state.offset, head=state.head or None,
                              updated_at=datetime.now(timezone.utc)))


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
