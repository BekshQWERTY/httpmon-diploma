"""Настройка правил детектора и белый список."""
import ipaddress
import logging
from datetime import datetime, timezone
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import get_session
from ..detector.rules import RULES, effective, load_rules, validate_params
from ..models import RuleOverride, User, WhitelistEntry
from .deps import admin_user, current_user
from .schemas import RuleOut, WhitelistOut

router = APIRouter(prefix="/api/rules", tags=["Правила"], dependencies=[Depends(current_user)])
whitelist_router = APIRouter(prefix="/api/whitelist", tags=["Правила"], dependencies=[Depends(current_user)])
audit = logging.getLogger("security")

# Подсеть шире /16 (IPv4) или /48 (IPv6) почти наверняка ошибка: она выключила бы обнаружение для огромной части адресов
MIN_PREFIX = {4: 16, 6: 48}


class RuleUpdate(BaseModel):
    enabled: bool | None = None
    severity: Literal["low", "medium", "high"] | None = None
    params: dict[str, Any] | None = Field(None, description="изменяемые параметры, например {\"threshold\": 50}")
    reset: bool = Field(False, description="вернуть настройки по умолчанию")


class WhitelistIn(BaseModel):
    cidr: str = Field(max_length=50, description="IP-адрес или подсеть: 10.0.6.12, 192.168.0.0/24")
    comment: str = Field("", max_length=300)


def _rule_out(code: str, cfg) -> RuleOut:
    r = RULES[code]
    return RuleOut(code=code, name=r.name, description=r.description, kind=r.kind, enabled=cfg.enabled,
                   severity=cfg.severity, default_severity=r.severity, params=cfg.params, defaults=r.params)


@router.get("", response_model=list[RuleOut], summary="Правила детектора")
def list_rules(session: Session = Depends(get_session)) -> list[RuleOut]:
    return [_rule_out(code, cfg) for code, cfg in load_rules(session).items()]


@router.patch("/{code}", response_model=RuleOut, summary="Изменить правило (администратор)")
def update_rule(code: str, data: RuleUpdate, user: User = Depends(admin_user), session: Session = Depends(get_session)) -> RuleOut:
    code = code.upper()
    if code not in RULES:
        raise HTTPException(404, "правило не найдено")
    override = session.get(RuleOverride, code)

    if data.reset:
        if override is not None:
            session.delete(override)
            session.commit()
            audit.info("правило %s сброшено к умолчанию администратором %r", code, user.login)
        return _rule_out(code, effective(RULES[code], None))

    if override is None:
        override = RuleOverride(code=code, params={})
        session.add(override)
    if data.params is not None:
        try:
            override.params = validate_params(code, {**(override.params or {}), **data.params})
        except ValueError as err:
            raise HTTPException(422, str(err)) from None
    if data.enabled is not None:
        override.enabled = data.enabled
    if data.severity is not None:
        override.severity = data.severity
    override.updated_at, override.updated_by = datetime.now(timezone.utc), user.login
    session.commit()
    audit.info("правило %s изменено администратором %r: %s", code, user.login,
               data.model_dump(exclude_none=True, exclude={"reset"}))
    return _rule_out(code, effective(RULES[code], override))


@whitelist_router.get("", response_model=list[WhitelistOut], summary="Белый список")
def list_whitelist(session: Session = Depends(get_session)) -> list[WhitelistOut]:
    return [WhitelistOut.model_validate(w) for w in session.scalars(select(WhitelistEntry).order_by(WhitelistEntry.id))]


@whitelist_router.post("", response_model=WhitelistOut, status_code=201, summary="Добавить в белый список (администратор)")
def add_whitelist(data: WhitelistIn, user: User = Depends(admin_user), session: Session = Depends(get_session)) -> WhitelistOut:
    try:
        network = ipaddress.ip_network(data.cidr.strip(), strict=False)
    except ValueError:
        raise HTTPException(422, "ожидается IP-адрес или подсеть, например 192.168.0.0/24") from None
    if network.prefixlen < MIN_PREFIX[network.version]:
        raise HTTPException(422, f"подсеть слишком широкая: допустимо не шире /{MIN_PREFIX[network.version]}")
    cidr = str(network)
    if session.scalar(select(WhitelistEntry.id).where(WhitelistEntry.cidr == cidr)) is not None:
        raise HTTPException(409, f"{cidr} уже в белом списке")
    entry = WhitelistEntry(cidr=cidr, comment=data.comment.strip(), created_at=datetime.now(timezone.utc), created_by=user.login)
    session.add(entry)
    session.commit()
    audit.info("белый список: добавлен %s администратором %r", cidr, user.login)
    return WhitelistOut.model_validate(entry)


@whitelist_router.delete("/{entry_id}", status_code=204, summary="Удалить из белого списка (администратор)")
def delete_whitelist(entry_id: int, user: User = Depends(admin_user), session: Session = Depends(get_session)) -> Response:
    entry = session.get(WhitelistEntry, entry_id)
    if entry is None:
        raise HTTPException(404, "запись не найдена")
    session.delete(entry)
    session.commit()
    audit.info("белый список: удалён %s администратором %r", entry.cidr, user.login)
    return Response(status_code=204)
