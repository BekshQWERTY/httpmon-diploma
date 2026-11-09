"""Разбор строк журнала Zeek http.log в формате JSON (LogAscii::use_json=T)."""
import json
from datetime import datetime, timezone
from typing import Any


def _clean(text: str, limit: int | None = None) -> str:
    text = text.replace("\x00", "")  # PostgreSQL не хранит NUL в текстовых полях
    return text[:limit] if limit else text


def _str(value: Any, limit: int | None = None) -> str | None:
    if value is None:
        return None
    return _clean(str(value), limit)


def _int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _ts(value: Any) -> datetime:
    """Zeek по умолчанию пишет время как Unix epoch, но допускаем и ISO 8601."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return datetime.fromtimestamp(value, tz=timezone.utc)
    if isinstance(value, str):
        try:
            return datetime.fromtimestamp(float(value), tz=timezone.utc)
        except ValueError:
            parsed = datetime.fromisoformat(value)
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    raise ValueError(f"неизвестный формат времени: {value!r}")


def parse_http_line(line: str, sensor: str) -> dict[str, Any] | None:
    """Превращает строку http.log в словарь для таблицы http_events.

    Возвращает None для пустых строк, комментариев и повреждённых записей:
    одна битая строка не должна останавливать загрузку всего журнала.
    """
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    try:
        rec = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(rec, dict):
        return None

    try:
        event: dict[str, Any] = {
            "ts": _ts(rec["ts"]),
            "uid": _clean(str(rec["uid"]), 32),
            "src_ip": _clean(str(rec["id.orig_h"]), 45),
            "src_port": int(rec["id.orig_p"]),
            "dst_ip": _clean(str(rec["id.resp_h"]), 45),
            "dst_port": int(rec["id.resp_p"]),
        }
    except (KeyError, TypeError, ValueError, OverflowError):
        return None

    event.update(
        trans_depth=_int(rec.get("trans_depth")) or 1,
        method=_str(rec.get("method"), 16),
        host=_str(rec.get("host"), 255),
        uri=_str(rec.get("uri")),
        referrer=_str(rec.get("referrer")),
        user_agent=_str(rec.get("user_agent")),
        http_version=_str(rec.get("version"), 8),
        status_code=_int(rec.get("status_code")),
        status_msg=_str(rec.get("status_msg"), 128),
        request_body_len=_int(rec.get("request_body_len")),
        response_body_len=_int(rec.get("response_body_len")),
        sensor=_clean(sensor, 64),
    )
    return event
