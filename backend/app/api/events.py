"""Список HTTP-запросов, карточка запроса, выгрузка в CSV."""
import csv
import io
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..db import get_session
from ..models import HttpEvent
from .deps import current_user
from .filters import EventFilters, apply_filters, event_filters
from .schemas import EventOut, EventPage

router = APIRouter(prefix="/api/events", tags=["События"], dependencies=[Depends(current_user)])


@router.get("", response_model=EventPage, summary="Список HTTP-запросов с фильтрами")
def list_events(
    filters: EventFilters = Depends(event_filters),
    page: int = Query(1, ge=1, le=100_000),
    size: int = Query(50, ge=1, le=200),
    sort: Literal["-ts", "ts"] = Query("-ts", description="-ts — сначала новые, ts — сначала старые"),
    session: Session = Depends(get_session),
) -> EventPage:
    base = apply_filters(select(HttpEvent), filters)
    total = session.scalar(select(func.count()).select_from(base.subquery())) or 0
    if sort == "-ts":
        order = (HttpEvent.ts.desc(), HttpEvent.id.desc())
    else:
        order = (HttpEvent.ts.asc(), HttpEvent.id.asc())
    rows = session.scalars(base.order_by(*order).offset((page - 1) * size).limit(size)).all()
    return EventPage(items=[EventOut.model_validate(r) for r in rows], total=total, page=page, size=size)


CSV_COLUMNS = ("ts", "src_ip", "src_port", "dst_ip", "dst_port", "method", "host", "uri", "status_code",
               "status_msg", "user_agent", "referrer", "request_body_len", "response_body_len", "uid", "sensor")


def _csv_cell(value: object) -> object:
    """Защита от CSV-инъекции: URI и User-Agent приходят от атакующего, и строка вида
    «=HYPERLINK(…)» выполнилась бы как формула при открытии файла в Excel."""
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


@router.get("/export.csv", summary="Выгрузка запросов в CSV (с теми же фильтрами)")
def export_csv(
    filters: EventFilters = Depends(event_filters),
    limit: int = Query(10_000, ge=1, le=100_000),
    session: Session = Depends(get_session),
) -> Response:
    stmt = apply_filters(select(HttpEvent), filters).order_by(HttpEvent.ts.desc(), HttpEvent.id.desc()).limit(limit)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(CSV_COLUMNS)
    for ev in session.scalars(stmt.execution_options(yield_per=1000)):
        writer.writerow([_csv_cell(ev.ts.isoformat() if col == "ts" else getattr(ev, col)) for col in CSV_COLUMNS])
    return Response(
        content="﻿" + buf.getvalue(),  # BOM — чтобы Excel правильно показал кириллицу
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="http-events.csv"'},
    )


@router.get("/{event_id}", response_model=EventOut, summary="Один HTTP-запрос")
def get_event(event_id: int, session: Session = Depends(get_session)) -> EventOut:
    event = session.get(HttpEvent, event_id)
    if event is None:
        raise HTTPException(404, "событие не найдено")
    return EventOut.model_validate(event)
