"""Оценка качества обнаружения по журналу проведённых сценариев (для главы 3).

Файл сценариев — CSV (разделитель «,» или «;», можно сохранить из Excel), первая строка — заголовок:

    name;src_ip;start;end;expected
    Обычная работа с магазином;172.20.0.1;2026-11-20T10:00:00+05:00;2026-11-20T10:30:00+05:00;-
    Перебор директорий;172.20.0.1;2026-11-20T10:40:00+05:00;2026-11-20T10:44:00+05:00;R2 R5

* start, end — время начала и конца сценария, ISO 8601 обязательно со смещением часового пояса;
* src_ip — адрес, с которого шёл сценарий, или «*» — любой;
* expected — ожидаемые правила через пробел; «-» — нормальный трафик: любой инцидент в нём
  считается ложным срабатыванием.

    docker compose run --rm --no-deps -v "$PWD/docs/results:/results:ro" api \\
      python -m app.evaluate /results/scenarios.csv > docs/results/detection.md
"""
import argparse
import csv
import re
from dataclasses import dataclass, field
from datetime import datetime

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from .db import SessionLocal, engine, wait_for_db
from .detector.rules import RULES
from .models import Alert, HttpEvent

RULE_RE = re.compile(r"^R[1-7]$")


@dataclass
class Scenario:
    name: str
    src_ip: str | None
    start: datetime
    end: datetime
    expected: set[str]

    @property
    def is_normal(self) -> bool:
        return not self.expected


@dataclass
class Outcome:
    scenario: Scenario
    events: int
    first_ts: datetime | None
    detected: bool | None  # None — сценарий нормального трафика
    ttd_seconds: float | None
    fired: list[str] = field(default_factory=list)
    unexpected: list[str] = field(default_factory=list)
    alert_ids: list[int] = field(default_factory=list)


def _time(value: str, line: int, column: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value.strip())
    except ValueError:
        raise ValueError(f"строка {line}: {column} — ожидается время ISO 8601, например 2026-11-20T10:40:00+05:00") from None
    if parsed.tzinfo is None:
        raise ValueError(f"строка {line}: {column} — укажите часовой пояс, например +05:00")
    return parsed


def load_scenarios(path: str) -> list[Scenario]:
    with open(path, encoding="utf-8-sig", newline="") as f:
        sample = f.read(4096)
        f.seek(0)
        dialect = csv.Sniffer().sniff(sample, delimiters=",;")
        reader = csv.DictReader(f, dialect=dialect)
        missing = {"name", "src_ip", "start", "end", "expected"} - set(reader.fieldnames or [])
        if missing:
            raise ValueError(f"в заголовке нет столбцов: {', '.join(sorted(missing))}")
        scenarios = []
        for line, row in enumerate(reader, start=2):
            start, end = _time(row["start"], line, "start"), _time(row["end"], line, "end")
            if end <= start:
                raise ValueError(f"строка {line}: end должен быть позже start")
            tokens = row["expected"].replace(",", " ").split()
            expected = set() if tokens in ([], ["-"]) else {t.upper() for t in tokens}
            bad = [t for t in expected if not RULE_RE.match(t)]
            if bad:
                raise ValueError(f"строка {line}: неизвестные правила {', '.join(bad)} (допустимо R1–R7 или «-»)")
            src = row["src_ip"].strip()
            scenarios.append(Scenario(row["name"].strip(), None if src in ("", "*") else src, start, end, expected))
    return scenarios


def evaluate(session: Session, scenarios: list[Scenario]) -> list[Outcome]:
    outcomes = []
    for sc in scenarios:
        ev = select(func.count(), func.min(HttpEvent.ts)).where(HttpEvent.ts >= sc.start, HttpEvent.ts <= sc.end)
        if sc.src_ip:
            ev = ev.where(HttpEvent.src_ip == sc.src_ip)
        events, first_ts = session.execute(ev).one()

        q = select(Alert).where(Alert.window_end >= sc.start, Alert.window_start <= sc.end)
        if sc.src_ip:
            # правила R6, R7 считают весь трафик и не привязаны к источнику
            q = q.where(or_(Alert.src_ip == sc.src_ip, Alert.src_ip.is_(None)))
        alerts = list(session.scalars(q.order_by(Alert.created_at)))
        fired = sorted({a.rule_code for a in alerts})

        if sc.is_normal:
            outcomes.append(Outcome(sc, events, first_ts, None, None, fired, fired, [a.id for a in alerts]))
            continue
        matched = [a for a in alerts if a.rule_code in sc.expected]
        ttd = None
        if matched and first_ts is not None:
            ttd = max(0.0, (min(a.created_at for a in matched) - first_ts).total_seconds())
        outcomes.append(Outcome(sc, events, first_ts, bool(matched), ttd, fired,
                                sorted(set(fired) - sc.expected), [a.id for a in alerts]))
    return outcomes


def _fmt_seconds(value: float | None) -> str:
    if value is None:
        return "—"
    return f"{value:.0f} с" if value < 120 else f"{value / 60:.1f} мин".replace(".", ",")


def render(outcomes: list[Outcome], offline: bool = False) -> str:
    out = [
        "# Качество обнаружения",
        "",
        "| Сценарий | Источник | Запросов | Ожидалось | Сработало | Результат | Время до срабатывания | Инциденты |",
        "|---|---|---:|---|---|---|---:|---|",
    ]
    for o in outcomes:
        sc = o.scenario
        expected = "—" if sc.is_normal else ", ".join(sorted(sc.expected))
        fired = ", ".join(o.fired) or "—"
        if sc.is_normal:
            result = "ложных срабатываний нет" if not o.fired else f"ложные: {', '.join(o.unexpected)}"
        else:
            result = "обнаружено" if o.detected else "**не обнаружено**"
        ttd = "—" if offline or sc.is_normal else _fmt_seconds(o.ttd_seconds)
        ids = ", ".join(f"#{i}" for i in o.alert_ids) or "—"
        out.append(f"| {sc.name} | {sc.src_ip or 'любой'} | {o.events} | {expected} | {fired} | {result} | {ttd} | {ids} |")

    attacks = [o for o in outcomes if not o.scenario.is_normal]
    normal = [o for o in outcomes if o.scenario.is_normal]
    out.append("")
    if attacks:
        found = sum(1 for o in attacks if o.detected)
        times = sorted(o.ttd_seconds for o in attacks if o.ttd_seconds is not None)
        out.append(f"* Обнаружено сценариев атак: **{found} из {len(attacks)}** ({found / len(attacks):.0%}).")
        if times and not offline:
            median = times[len(times) // 2]
            out.append(f"* Время до срабатывания: медиана {_fmt_seconds(median)}, максимум {_fmt_seconds(times[-1])}.")
    if normal:
        requests = sum(o.events for o in normal)
        false_alerts = sum(len(o.alert_ids) for o in normal)
        rate = false_alerts / requests * 1000 if requests else 0
        out.append(f"* Нормальный трафик: {requests} запросов, ложных инцидентов: **{false_alerts}** "
                   f"({rate:.2f} на 1000 запросов)".replace(".", ",", 1) + ".")
    extra = sorted({r for o in attacks for r in o.unexpected})
    if extra:
        names = ", ".join(f"{r} ({RULES[r].name})" for r in extra)
        out.append(f"* Сопутствующие срабатывания в сценариях атак (не ошибка, а дополнительные признаки): {names}.")
    if offline:
        out.append("* Время до срабатывания не указано: данные загружены офлайн из pcap.")
    out.append("")
    return "\n".join(out)


def main() -> None:
    parser = argparse.ArgumentParser(description="Оценка обнаружения по файлу сценариев (результат — Markdown в stdout)")
    parser.add_argument("scenarios", help="CSV-файл сценариев")
    parser.add_argument("--offline", action="store_true", help="события загружены из pcap: не считать время до срабатывания")
    args = parser.parse_args()
    try:
        scenarios = load_scenarios(args.scenarios)
    except (OSError, ValueError, csv.Error) as err:
        raise SystemExit(f"ошибка в файле сценариев: {err}") from None
    wait_for_db(engine)
    with SessionLocal() as session:
        print(render(evaluate(session, scenarios), offline=args.offline))


if __name__ == "__main__":
    main()
