"""Выгрузка данных базы для демо-версии интерфейса (статический сайт без сервера).

Пишет в stdout один JSON: запросы, инциденты с карточками, правила, пользователи, белый список.
Формат каждой записи — тот же, что отдаёт API (те же схемы), поэтому интерфейс в демо-режиме
показывает данные так же, как с настоящим сервером. Хэши паролей и токены не выгружаются.

    scripts/export_demo.sh      # → frontend/public/demo/data.json
"""
import json
import sys
from datetime import datetime, timezone

from sqlalchemy import select

from .api.alerts import _detail
from .api.rules import _rule_out
from .api.schemas import EventOut, UserOut, WhitelistOut
from .db import SessionLocal
from .detector.rules import load_rules
from .models import Alert, HttpEvent, User, WhitelistEntry

EVENT_COLUMNS = list(EventOut.model_fields)


def export() -> dict:
    with SessionLocal() as session:
        events = session.scalars(select(HttpEvent).order_by(HttpEvent.ts.desc(), HttpEvent.id.desc()))
        rows = [list(EventOut.model_validate(ev).model_dump(mode="json").values()) for ev in events]
        alerts = [_detail(session, a).model_dump(mode="json")
                  for a in session.scalars(select(Alert).order_by(Alert.id))]
        rules = [_rule_out(code, cfg).model_dump(mode="json") for code, cfg in load_rules(session).items()]
        users = [UserOut.model_validate(u).model_dump(mode="json") for u in session.scalars(select(User).order_by(User.id))]
        whitelist = [WhitelistOut.model_validate(w).model_dump(mode="json")
                     for w in session.scalars(select(WhitelistEntry).order_by(WhitelistEntry.id))]
    return {
        "exported_at": datetime.now(timezone.utc).isoformat(),
        # Запросы — таблицей (имена полей один раз), так файл почти вдвое меньше
        "events": {"columns": EVENT_COLUMNS, "rows": rows},
        "alerts": alerts,
        "rules": rules,
        "users": users,
        "whitelist": whitelist,
    }


if __name__ == "__main__":
    json.dump(export(), sys.stdout, ensure_ascii=False, separators=(",", ":"))
