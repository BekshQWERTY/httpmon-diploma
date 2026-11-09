"""Инциденты: список, карточка, смена статуса."""
import ipaddress
import logging
from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..db import get_session
from ..detector.rules import RULES
from ..models import Alert, AlertLog, User, WhitelistEntry
from .deps import admin_user, current_user
from .schemas import AlertDetail, AlertLogOut, AlertOut, AlertPage

router = APIRouter(prefix="/api/alerts", tags=["Инциденты"], dependencies=[Depends(current_user)])
audit = logging.getLogger("security")

STATUSES = ("new", "in_progress", "closed", "false_positive")
STATUS_NAMES = {"new": "Новый", "in_progress": "В работе", "closed": "Закрыт", "false_positive": "Ложное срабатывание"}
TRANSITIONS = {
    "new": {"in_progress", "closed", "false_positive"},
    "in_progress": {"closed", "false_positive"},
    "closed": {"new"},
    "false_positive": {"new"},
}
# Какие запросы показать по ссылке «все запросы инцидента»
EVENT_STATUS_FILTER = {"R2": "404", "R3": "4xx", "R6": "5xx"}


class AlertUpdate(BaseModel):
    status: Literal["new", "in_progress", "closed", "false_positive"]
    comment: str | None = Field(None, max_length=500)
    whitelist_source: bool = Field(False, description="при отметке ложного срабатывания добавить источник в белый список")


def _out(a: Alert) -> AlertOut:
    return AlertOut(
        id=a.id, rule_code=a.rule_code, rule_name=RULES[a.rule_code].name if a.rule_code in RULES else a.rule_code,
        severity=a.severity, src_ip=a.src_ip, title=a.title, description=a.description,
        window_start=a.window_start, window_end=a.window_end, events_count=a.events_count,
        status=a.status, created_at=a.created_at, updated_at=a.updated_at,
    )


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat()


def _detail(session: Session, a: Alert) -> AlertDetail:
    log = session.scalars(select(AlertLog).where(AlertLog.alert_id == a.id).order_by(AlertLog.ts, AlertLog.id))
    events_filter = {"from": _iso(a.window_start), "to": _iso(a.window_end + timedelta(milliseconds=1))}
    if a.src_ip:
        events_filter["src_ip"] = a.src_ip
    if a.rule_code in EVENT_STATUS_FILTER:
        events_filter["status"] = EVENT_STATUS_FILTER[a.rule_code]
    return AlertDetail(**_out(a).model_dump(), details=a.details or {},
                       log=[AlertLogOut.model_validate(entry) for entry in log], events_filter=events_filter)


@router.get("", response_model=AlertPage, summary="Список инцидентов")
def list_alerts(
    status: Literal["open", "new", "in_progress", "closed", "false_positive", "all"] = Query(
        "open", description="open — новые и в работе"),
    severity: Literal["low", "medium", "high"] | None = None,
    rule: str | None = Query(None, max_length=4, description="код правила, например R2"),
    src_ip: str | None = Query(None, max_length=45),
    ts_from: datetime | None = Query(None, alias="from", description="инциденты, окно которых пересекается с периодом"),
    ts_to: datetime | None = Query(None, alias="to"),
    page: int = Query(1, ge=1, le=100_000),
    size: int = Query(50, ge=1, le=200),
    session: Session = Depends(get_session),
) -> AlertPage:
    conds = []
    if ts_from is not None:
        conds.append(Alert.window_end >= ts_from)
    if ts_to is not None:
        conds.append(Alert.window_start < ts_to)
    if severity:
        conds.append(Alert.severity == severity)
    if rule:
        conds.append(Alert.rule_code == rule.upper())
    if src_ip:
        conds.append(Alert.src_ip == src_ip)

    by_status = dict(session.execute(select(Alert.status, func.count()).where(*conds).group_by(Alert.status)).all())
    counts = {s: by_status.get(s, 0) for s in STATUSES}
    counts["open"] = counts["new"] + counts["in_progress"]
    counts["all"] = sum(by_status.values())

    if status == "open":
        conds.append(Alert.status.in_(("new", "in_progress")))
    elif status != "all":
        conds.append(Alert.status == status)

    total = session.scalar(select(func.count()).select_from(Alert).where(*conds)) or 0
    rows = session.scalars(
        select(Alert).where(*conds).order_by(Alert.window_end.desc(), Alert.id.desc()).offset((page - 1) * size).limit(size)
    )
    return AlertPage(items=[_out(a) for a in rows], total=total, page=page, size=size, counts=counts)


@router.get("/{alert_id}", response_model=AlertDetail, summary="Карточка инцидента")
def get_alert(alert_id: int, session: Session = Depends(get_session)) -> AlertDetail:
    alert = session.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(404, "инцидент не найден")
    return _detail(session, alert)


@router.patch("/{alert_id}", response_model=AlertDetail, summary="Сменить статус инцидента (администратор)")
def update_alert(
    alert_id: int,
    data: AlertUpdate,
    user: User = Depends(admin_user),
    session: Session = Depends(get_session),
) -> AlertDetail:
    alert = session.get(Alert, alert_id, with_for_update=True)
    if alert is None:
        raise HTTPException(404, "инцидент не найден")
    changing = data.status != alert.status
    if changing and data.status not in TRANSITIONS[alert.status]:
        raise HTTPException(409, f"нельзя перевести инцидент из «{STATUS_NAMES[alert.status]}» в «{STATUS_NAMES[data.status]}»")
    if data.whitelist_source and (data.status != "false_positive" or not alert.src_ip):
        raise HTTPException(422, "в белый список добавляется источник инцидента при отметке ложного срабатывания")

    now = datetime.now(timezone.utc)
    comment = f" Комментарий: {data.comment.strip()}" if data.comment and data.comment.strip() else ""
    if changing:
        old = alert.status
        alert.status, alert.updated_at = data.status, now
        session.add(AlertLog(alert_id=alert.id, ts=now, actor=user.login, action="status",
                             message=f"Статус: {STATUS_NAMES[old]} → {STATUS_NAMES[data.status]}.{comment}"))
    elif comment:
        session.add(AlertLog(alert_id=alert.id, ts=now, actor=user.login, action="comment", message=comment.strip()))

    if data.whitelist_source:
        cidr = str(ipaddress.ip_network(alert.src_ip, strict=False))
        if session.scalar(select(WhitelistEntry.id).where(WhitelistEntry.cidr == cidr)) is None:
            session.add(WhitelistEntry(cidr=cidr, comment=f"ложное срабатывание, инцидент #{alert.id}",
                                       created_at=now, created_by=user.login))
        session.add(AlertLog(alert_id=alert.id, ts=now, actor=user.login, action="whitelist",
                             message=f"Источник {cidr} добавлен в белый список"))
    session.commit()
    if changing or data.whitelist_source:
        audit.info("инцидент #%d: статус=%s белый_список=%s администратор=%r",
                   alert.id, alert.status, data.whitelist_source, user.login)
    return _detail(session, alert)
