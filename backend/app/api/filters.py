"""Общие фильтры для списка событий и статистики."""
import re
from dataclasses import dataclass
from datetime import datetime

from fastapi import HTTPException, Query
from sqlalchemy import Select, or_

from ..models import HttpEvent

STATUS_RE = re.compile(r"^(?:([1-5])xx|(\d{3}))$", re.IGNORECASE)


@dataclass(frozen=True)
class EventFilters:
    ts_from: datetime | None = None
    ts_to: datetime | None = None
    method: str | None = None
    status: str | None = None
    src_ip: str | None = None
    host: str | None = None
    uri_contains: str | None = None
    ua_contains: str | None = None
    q: str | None = None


def event_filters(
    ts_from: datetime | None = Query(None, alias="from", description="начало периода, ISO 8601 (включительно)"),
    ts_to: datetime | None = Query(None, alias="to", description="конец периода, ISO 8601 (не включительно)"),
    method: str | None = Query(None, max_length=16, description="HTTP-метод: GET, POST…"),
    status: str | None = Query(None, max_length=3, description="код ответа (404) или класс (4xx)"),
    src_ip: str | None = Query(None, max_length=45, description="IP-адрес источника"),
    host: str | None = Query(None, max_length=255, description="значение заголовка Host"),
    uri_contains: str | None = Query(None, max_length=200, description="подстрока в URI"),
    ua_contains: str | None = Query(None, max_length=200, description="подстрока в User-Agent"),
    q: str | None = Query(None, max_length=200, description="поиск сразу по URI, IP-адресу и User-Agent"),
) -> EventFilters:
    if status and not STATUS_RE.match(status):
        raise HTTPException(422, "status: ожидается код (404) или класс (4xx)")
    return EventFilters(ts_from, ts_to, method, status, src_ip, host, uri_contains, ua_contains, q)


def apply_filters(stmt: Select, f: EventFilters) -> Select:
    e = HttpEvent
    if f.ts_from is not None:
        stmt = stmt.where(e.ts >= f.ts_from)
    if f.ts_to is not None:
        stmt = stmt.where(e.ts < f.ts_to)
    if f.method:
        stmt = stmt.where(e.method == f.method.upper())
    if f.status:
        match = STATUS_RE.match(f.status)
        if match.group(1):
            low = int(match.group(1)) * 100
            stmt = stmt.where(e.status_code >= low, e.status_code < low + 100)
        else:
            stmt = stmt.where(e.status_code == int(match.group(2)))
    if f.src_ip:
        stmt = stmt.where(e.src_ip == f.src_ip)
    if f.host:
        stmt = stmt.where(e.host == f.host)
    if f.uri_contains:
        stmt = stmt.where(e.uri.icontains(f.uri_contains, autoescape=True))
    if f.ua_contains:
        stmt = stmt.where(e.user_agent.icontains(f.ua_contains, autoescape=True))
    if f.q:
        stmt = stmt.where(
            or_(
                e.uri.icontains(f.q, autoescape=True),
                e.src_ip.icontains(f.q, autoescape=True),
                e.user_agent.icontains(f.q, autoescape=True),
            )
        )
    return stmt
