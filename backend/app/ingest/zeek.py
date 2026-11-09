"""Разбор строк журнала Zeek http.log в формате JSON (LogAscii::use_json=T).

Содержимое журнала формирует атакующий (URI, User-Agent, Referrer, Host), поэтому
каждое поле проверяется: строки очищаются и обрезаются, числа проверяются на диапазон.
Запись, которую нельзя безопасно сохранить, пропускается, а не роняет загрузку.
"""
import json
import math
from datetime import datetime, timezone
from typing import Any

from .. import config

INT32_MAX = 2**31 - 1
INT64_MAX = 2**63 - 1
# Время за пределами этих границ — повреждённая или подделанная запись
TS_MIN = datetime(2000, 1, 1, tzinfo=timezone.utc).timestamp()
TS_MAX = datetime(2100, 1, 1, tzinfo=timezone.utc).timestamp()


def _clean(text: str, limit: int | None = None) -> str:
    text = text.replace("\x00", "")  # PostgreSQL не хранит NUL в текстовых полях
    # Одиночные суррогаты (\ud800 в JSON) не кодируются в UTF-8 и сорвали бы вставку в БД
    text = text.encode("utf-8", "replace").decode("utf-8")
    return text[:limit] if limit else text


def _str(value: Any, limit: int | None = None) -> str | None:
    if value is None:
        return None
    return _clean(str(value), limit or config.MAX_FIELD_LENGTH)


def _int(value: Any, low: int, high: int) -> int | None:
    """Целое в диапазоне [low, high] или None."""
    if value is None or isinstance(value, bool):
        return None
    try:
        number = int(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return number if low <= number <= high else None


def _ts(value: Any) -> datetime:
    """Zeek по умолчанию пишет время как Unix epoch, но допускаем и ISO 8601."""
    if isinstance(value, bool):
        raise ValueError("время не может быть логическим значением")
    if isinstance(value, (int, float)):
        epoch = float(value)
    elif isinstance(value, str):
        try:
            epoch = float(value)
        except ValueError:
            parsed = datetime.fromisoformat(value)
            epoch = (parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)).timestamp()
    else:
        raise ValueError(f"неизвестный формат времени: {value!r}")
    if not math.isfinite(epoch) or not TS_MIN <= epoch <= TS_MAX:
        raise ValueError("время вне допустимого диапазона")
    return datetime.fromtimestamp(epoch, tz=timezone.utc)


def parse_http_line(line: str, sensor: str) -> dict[str, Any] | None:
    """Превращает строку http.log в словарь для таблицы http_events.

    Возвращает None для пустых строк, комментариев и повреждённых записей:
    одна битая строка не должна останавливать загрузку всего журнала.
    """
    line = line.strip()
    if not line or line.startswith("#") or len(line) > 4 * config.MAX_FIELD_LENGTH + 4096:
        return None
    try:
        rec = json.loads(line)
    except (json.JSONDecodeError, RecursionError):
        return None
    if not isinstance(rec, dict):
        return None

    try:
        src_port = _int(rec["id.orig_p"], 0, 65535)
        dst_port = _int(rec["id.resp_p"], 0, 65535)
        if src_port is None or dst_port is None:
            return None
        event: dict[str, Any] = {
            "ts": _ts(rec["ts"]),
            "uid": _clean(str(rec["uid"]), 32),
            "src_ip": _clean(str(rec["id.orig_h"]), 45),
            "src_port": src_port,
            "dst_ip": _clean(str(rec["id.resp_h"]), 45),
            "dst_port": dst_port,
        }
    except (KeyError, TypeError, ValueError, OverflowError, OSError):
        return None

    event.update(
        trans_depth=_int(rec.get("trans_depth"), 1, INT32_MAX) or 1,
        method=_str(rec.get("method"), 16),
        host=_str(rec.get("host"), 255),
        uri=_str(rec.get("uri")),
        referrer=_str(rec.get("referrer")),
        user_agent=_str(rec.get("user_agent")),
        http_version=_str(rec.get("version"), 8),
        status_code=_int(rec.get("status_code"), 100, 999),
        status_msg=_str(rec.get("status_msg"), 128),
        request_body_len=_int(rec.get("request_body_len"), 0, INT64_MAX),
        response_body_len=_int(rec.get("response_body_len"), 0, INT64_MAX),
        sensor=_clean(sensor, 64),
    )
    return event
