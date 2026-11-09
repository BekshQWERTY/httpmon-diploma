"""Модель данных."""
from datetime import datetime

from typing import Any

from sqlalchemy import JSON, BigInteger, Boolean, DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base

JsonType = JSON().with_variant(JSONB(), "postgresql")


class HttpEvent(Base):
    """Одна HTTP-транзакция (запрос + ответ) из журнала Zeek http.log."""

    __tablename__ = "http_events"
    __table_args__ = (
        # uid соединения + номер транзакции в нём однозначно определяют запись Zeek:
        # повторная загрузка того же журнала не создаёт дублей.
        UniqueConstraint("uid", "trans_depth", name="uq_http_events_uid_depth"),
        Index("ix_http_events_src_ts", "src_ip", "ts"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    uid: Mapped[str] = mapped_column(String(32))
    trans_depth: Mapped[int] = mapped_column(Integer)
    src_ip: Mapped[str] = mapped_column(String(45))
    src_port: Mapped[int] = mapped_column(Integer)
    dst_ip: Mapped[str] = mapped_column(String(45))
    dst_port: Mapped[int] = mapped_column(Integer)
    method: Mapped[str | None] = mapped_column(String(16))
    host: Mapped[str | None] = mapped_column(String(255), index=True)
    uri: Mapped[str | None] = mapped_column(Text)
    referrer: Mapped[str | None] = mapped_column(Text)
    user_agent: Mapped[str | None] = mapped_column(Text)
    http_version: Mapped[str | None] = mapped_column(String(8))
    status_code: Mapped[int | None] = mapped_column(Integer, index=True)
    status_msg: Mapped[str | None] = mapped_column(String(128))
    request_body_len: Mapped[int | None] = mapped_column(BigInteger)
    response_body_len: Mapped[int | None] = mapped_column(BigInteger)
    sensor: Mapped[str] = mapped_column(String(64))


class IngestState(Base):
    """Позиция чтения журнала: после перезапуска загрузка продолжается с этого места."""

    __tablename__ = "ingest_state"

    path: Mapped[str] = mapped_column(String(512), primary_key=True)
    inode: Mapped[int] = mapped_column(BigInteger)
    offset: Mapped[int] = mapped_column(BigInteger)
    head: Mapped[str | None] = mapped_column(String(64))  # отпечаток первой строки — узнать подменённый файл
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class User(Base):
    """Пользователь веб-интерфейса."""

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    login: Mapped[str] = mapped_column(String(64), unique=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(16))  # admin | viewer
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Номер «поколения» токенов: при выходе, смене пароля или роли увеличивается,
    # и все ранее выданные токены пользователя перестают действовать.
    token_version: Mapped[int] = mapped_column(Integer, default=0, server_default="0")


class Alert(Base):
    """Инцидент: одно или несколько срабатываний правила, склеенных по источнику и времени."""

    __tablename__ = "alerts"
    __table_args__ = (Index("ix_alerts_lookup", "rule_code", "src_ip", "status", "window_end"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    rule_code: Mapped[str] = mapped_column(String(8))
    severity: Mapped[str] = mapped_column(String(8))  # low | medium | high
    src_ip: Mapped[str | None] = mapped_column(String(45))  # None — правило по всему трафику (R6, R7)
    title: Mapped[str] = mapped_column(String(200))
    description: Mapped[str] = mapped_column(Text)
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    window_end: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    events_count: Mapped[int] = mapped_column(Integer)
    details: Mapped[dict[str, Any]] = mapped_column(JsonType)
    status: Mapped[str] = mapped_column(String(16), index=True)  # new | in_progress | closed | false_positive
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class AlertLog(Base):
    """Журнал инцидента: создание детектором и действия пользователей."""

    __tablename__ = "alert_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    alert_id: Mapped[int] = mapped_column(ForeignKey("alerts.id", ondelete="CASCADE"), index=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    actor: Mapped[str] = mapped_column(String(64))  # логин пользователя или «detector»
    action: Mapped[str] = mapped_column(String(32))
    message: Mapped[str] = mapped_column(Text)


class RuleOverride(Base):
    """Изменённые настройки правила. Если строки нет, действуют значения по умолчанию."""

    __tablename__ = "rule_overrides"

    code: Mapped[str] = mapped_column(String(8), primary_key=True)
    enabled: Mapped[bool | None] = mapped_column(Boolean)
    severity: Mapped[str | None] = mapped_column(String(8))
    params: Mapped[dict[str, Any]] = mapped_column(JsonType, default=dict)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_by: Mapped[str] = mapped_column(String(64))


class WhitelistEntry(Base):
    """Адрес или подсеть, для которых детектор не создаёт инцидентов."""

    __tablename__ = "whitelist"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    cidr: Mapped[str] = mapped_column(String(50), unique=True)
    comment: Mapped[str] = mapped_column(String(300), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[str] = mapped_column(String(64))


class DetectorState(Base):
    """Номер последнего проанализированного события."""

    __tablename__ = "detector_state"

    name: Mapped[str] = mapped_column(String(32), primary_key=True)
    last_event_id: Mapped[int] = mapped_column(BigInteger)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
