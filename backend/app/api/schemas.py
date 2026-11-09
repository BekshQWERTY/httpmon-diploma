"""Схемы ответов API."""
from datetime import datetime

from pydantic import BaseModel, ConfigDict


class EventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    ts: datetime
    uid: str
    trans_depth: int
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    method: str | None
    host: str | None
    uri: str | None
    referrer: str | None
    user_agent: str | None
    http_version: str | None
    status_code: int | None
    status_msg: str | None
    request_body_len: int | None
    response_body_len: int | None
    sensor: str


class EventPage(BaseModel):
    items: list[EventOut]
    total: int
    page: int
    size: int


class Summary(BaseModel):
    total: int
    unique_src: int
    errors_4xx: int
    errors_5xx: int
    share_4xx: float
    share_5xx: float
    first_ts: datetime | None
    last_ts: datetime | None


class TimelinePoint(BaseModel):
    bucket: datetime
    c2xx: int
    c3xx: int
    c4xx: int
    c5xx: int
    other: int


class TopItem(BaseModel):
    value: str | None
    count: int
    errors: int


class StatusCount(BaseModel):
    status_code: int | None
    count: int


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    login: str
    role: str
    is_active: bool
    created_at: datetime
    last_login_at: datetime | None


class AlertOut(BaseModel):
    id: int
    rule_code: str
    rule_name: str
    severity: str
    src_ip: str | None
    title: str
    description: str
    window_start: datetime
    window_end: datetime
    events_count: int
    status: str
    created_at: datetime
    updated_at: datetime


class AlertLogOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    ts: datetime
    actor: str
    action: str
    message: str


class AlertDetail(AlertOut):
    details: dict
    log: list[AlertLogOut]
    events_filter: dict[str, str]


class AlertPage(BaseModel):
    items: list[AlertOut]
    total: int
    page: int
    size: int
    counts: dict[str, int]


class RuleOut(BaseModel):
    code: str
    name: str
    description: str
    kind: str
    enabled: bool
    severity: str
    default_severity: str
    params: dict
    defaults: dict


class WhitelistOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    cidr: str
    comment: str
    created_at: datetime
    created_by: str
