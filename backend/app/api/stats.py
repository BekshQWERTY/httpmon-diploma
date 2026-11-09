"""Агрегаты для дашборда: показатели, график по времени, топы, коды ответа."""
from typing import Literal

from fastapi import APIRouter, Depends, Query
from sqlalchemy import distinct, func, literal_column, select
from sqlalchemy.orm import Session

from ..db import get_session
from ..models import HttpEvent
from .deps import current_user
from .filters import EventFilters, apply_filters, event_filters
from .schemas import StatusCount, Summary, TimelinePoint, TopItem

router = APIRouter(prefix="/api/stats", tags=["Статистика"], dependencies=[Depends(current_user)])

e = HttpEvent


def _class_count(low: int):
    """Число ответов класса: 200 → 2xx, 400 → 4xx…"""
    return func.count().filter(e.status_code >= low, e.status_code < low + 100)


@router.get("/summary", response_model=Summary, summary="Ключевые показатели за период")
def summary(filters: EventFilters = Depends(event_filters), session: Session = Depends(get_session)) -> Summary:
    stmt = select(
        func.count(),
        func.count(distinct(e.src_ip)),
        _class_count(400),
        _class_count(500),
        func.min(e.ts),
        func.max(e.ts),
    ).select_from(e)
    total, unique_src, c4, c5, first_ts, last_ts = session.execute(apply_filters(stmt, filters)).one()
    return Summary(
        total=total,
        unique_src=unique_src,
        errors_4xx=c4,
        errors_5xx=c5,
        share_4xx=c4 / total if total else 0.0,
        share_5xx=c5 / total if total else 0.0,
        first_ts=first_ts,
        last_ts=last_ts,
    )


@router.get("/timeline", response_model=list[TimelinePoint], summary="Число запросов по интервалам времени")
def timeline(
    filters: EventFilters = Depends(event_filters),
    interval: int = Query(60, ge=10, le=86400, description="длина интервала, секунды"),
    session: Session = Depends(get_session),
) -> list[TimelinePoint]:
    # interval — проверенное целое число, поэтому его можно подставить в SQL как литерал.
    # Литерал (а не параметр) нужен, чтобы выражение в SELECT и GROUP BY совпадало дословно.
    bucket = func.date_bin(
        literal_column(f"INTERVAL '{int(interval)} seconds'"),
        e.ts,
        literal_column("TIMESTAMPTZ '2000-01-01 00:00:00+00'"),
    ).label("bucket")
    stmt = select(bucket, _class_count(200), _class_count(300), _class_count(400), _class_count(500), func.count())
    stmt = apply_filters(stmt.select_from(e), filters).group_by(bucket).order_by(bucket)
    return [
        TimelinePoint(bucket=b, c2xx=c2, c3xx=c3, c4xx=c4, c5xx=c5, other=total - c2 - c3 - c4 - c5)
        for b, c2, c3, c4, c5, total in session.execute(stmt)
    ]


TopField = Literal["path", "uri", "host", "src_ip", "user_agent"]


@router.get("/top", response_model=list[TopItem], summary="Самые частые значения поля")
def top(
    field: TopField = Query("path", description="path — URI без параметров запроса"),
    limit: int = Query(10, ge=1, le=100),
    filters: EventFilters = Depends(event_filters),
    session: Session = Depends(get_session),
) -> list[TopItem]:
    columns = {
        "path": func.split_part(e.uri, literal_column("'?'"), 1),
        "uri": e.uri,
        "host": e.host,
        "src_ip": e.src_ip,
        "user_agent": e.user_agent,
    }
    value = columns[field].label("value")
    count = func.count()
    stmt = select(value, count, func.count().filter(e.status_code >= 400)).select_from(e)
    stmt = apply_filters(stmt, filters).group_by(value).order_by(count.desc(), value).limit(limit)
    return [TopItem(value=v, count=c, errors=err) for v, c, err in session.execute(stmt)]


@router.get("/status-codes", response_model=list[StatusCount], summary="Распределение кодов ответа")
def status_codes(filters: EventFilters = Depends(event_filters), session: Session = Depends(get_session)) -> list[StatusCount]:
    count = func.count()
    stmt = apply_filters(select(e.status_code, count).select_from(e), filters)
    stmt = stmt.group_by(e.status_code).order_by(count.desc(), e.status_code)
    return [StatusCount(status_code=code, count=c) for code, c in session.execute(stmt)]
