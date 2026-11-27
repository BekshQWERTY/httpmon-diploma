"""Движок детектора аномалий.

Один проход (run_once):
1. Берёт события, загруженные после прошлого прохода (по возрастанию id).
2. Пороговые правила (R1–R3, R6) пересчитывают интервалы времени, в которые попали
   новые события, — по всем событиям интервала. Повторный пересчёт не создаёт дублей.
3. Сигнатурные правила (R4, R5) проверяют только новые события.
4. R7 сравнивает число запросов в минуту со скользящим средним.
5. Срабатывания склеиваются с открытым инцидентом того же правила и источника,
   если разрыв по времени не больше DETECTOR_MERGE_GAP, иначе создаётся новый инцидент.

Прогресс хранится по id, а не по времени, поэтому одинаково обрабатываются живой
трафик и записи pcap, загруженные задним числом.
"""
import ipaddress
import logging
import math
from collections import Counter, defaultdict
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import delete, func, literal_column, select, text
from sqlalchemy.exc import InterfaceError, OperationalError
from sqlalchemy.orm import Session

from .. import config
from ..models import Alert, AlertLog, DetectorState, HttpEvent, WhitelistEntry
from .rules import RULES, SEVERITIES, SEVERITY_RANK, RuleConfig, load_rules
from .signatures import CATEGORY_NAMES, LOW_IMPACT, match_uri, match_user_agent, normalize_uri

E = HttpEvent
log = logging.getLogger("detector")
ORIGIN = datetime(2000, 1, 1, tzinfo=timezone.utc)
ORIGIN_SQL = "TIMESTAMPTZ '2000-01-01 00:00:00+00'"
OPEN_STATUSES = ("new", "in_progress")
LOCK_ID = 7_340_002
CHUNK = 5000
MAX_SAMPLES = 10
STATE_NAME = "main"


@dataclass
class Finding:
    """Срабатывание правила в одном интервале времени."""

    rule: str
    src_ip: str | None
    start: datetime
    end: datetime
    bucket: str
    count: int
    severity: str
    mode: str = "set"  # set — пересчитанное число за интервал, add — прибавка новых событий
    matches: dict[str, int] = field(default_factory=dict)
    samples: list[dict[str, Any]] = field(default_factory=list)
    per_bucket: dict[str, Any] = field(default_factory=dict)
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass
class RunResult:
    new_events: int = 0
    findings: int = 0
    created: int = 0
    updated: int = 0
    skipped: bool = False
    rule_errors: list[str] = field(default_factory=list)


# ---------- вспомогательное ----------

def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat()


def _floor(ts: datetime, seconds: int) -> datetime:
    return ts - ((ts - ORIGIN) % timedelta(seconds=seconds))


def _bucket(seconds: int):
    # seconds — проверенное целое из настроек правила; литерал нужен для совпадения SELECT и GROUP BY
    return func.date_bin(literal_column(f"INTERVAL '{int(seconds)} seconds'"), E.ts, literal_column(ORIGIN_SQL))


SAMPLE_COLUMNS = (E.id, E.ts, E.method, E.uri, E.status_code, E.user_agent)


def _sample(ev: Any) -> dict[str, Any]:
    return {"id": ev.id, "ts": _iso(ev.ts), "method": ev.method, "uri": ev.uri,
            "status_code": ev.status_code, "user_agent": ev.user_agent}


def _samples(session: Session, conds: list, limit: int = 5) -> list[dict[str, Any]]:
    rows = session.execute(select(*SAMPLE_COLUMNS).where(*conds).order_by(E.ts.desc()).limit(limit))
    return [_sample(r) for r in rows]


def _lower(severity: str) -> str:
    return SEVERITIES[max(0, SEVERITY_RANK[severity] - 1)]


def _plural(n: int, one: str, few: str, many: str) -> str:
    a, b = n % 10, n % 100
    if a == 1 and b != 11:
        return one
    if 2 <= a <= 4 and not 12 <= b <= 14:
        return few
    return many


# ---------- правила ----------

def _threshold(session: Session, cfg: RuleConfig, tmin: datetime, tmax: datetime, condition) -> list[Finding]:
    """R1–R3: не меньше threshold событий с одного IP за окно window_seconds."""
    w, thr = cfg.params["window_seconds"], cfg.params["threshold"]
    start, end = _floor(tmin, w), _floor(tmax, w) + timedelta(seconds=w)
    bucket = _bucket(w).label("bucket")
    stmt = select(bucket, E.src_ip, func.count(), func.min(E.ts), func.max(E.ts)).where(E.ts >= start, E.ts < end)
    if condition is not None:
        stmt = stmt.where(condition)
    stmt = stmt.group_by(bucket, E.src_ip).having(func.count() >= thr)

    findings = []
    for b, src, cnt, first, last in session.execute(stmt).all():
        conds = [E.src_ip == src, E.ts >= first, E.ts <= last]
        if condition is not None:
            conds.append(condition)
        ua = session.scalar(
            select(E.user_agent).where(*conds).group_by(E.user_agent).order_by(func.count().desc()).limit(1)
        )
        findings.append(Finding(cfg.code, src, first, last, _iso(b), cnt, cfg.severity,
                                samples=_samples(session, conds), extra={"user_agent": ua}))
    return findings


def _share_5xx(session: Session, cfg: RuleConfig, tmin: datetime, tmax: datetime) -> list[Finding]:
    """R6: доля ответов 5xx за окно не меньше min_share (по всему трафику)."""
    p = cfg.params
    w = p["window_seconds"]
    start, end = _floor(tmin, w), _floor(tmax, w) + timedelta(seconds=w)
    bucket = _bucket(w).label("bucket")
    is_5xx = (E.status_code >= 500, E.status_code < 600)
    stmt = (
        select(bucket, func.count(), func.count().filter(*is_5xx), func.min(E.ts), func.max(E.ts))
        .where(E.ts >= start, E.ts < end)
        .group_by(bucket)
        .having(func.count() >= p["min_requests"])
    )
    findings = []
    for b, total, errors, first, last in session.execute(stmt).all():
        share = errors / total
        if share < p["min_share"]:
            continue
        findings.append(Finding(
            "R6", None, first, last, _iso(b), errors, cfg.severity,
            samples=_samples(session, [E.ts >= first, E.ts <= last, *is_5xx]),
            per_bucket={_iso(b): {"share": round(share, 4), "errors": errors, "total": total}},
        ))
    return findings


def _zscore(session: Session, cfg: RuleConfig, tmin: datetime, tmax: datetime) -> list[Finding]:
    """R7: z = (x − среднее) / max(σ, √среднего, 1) по предыдущим baseline_minutes минутам.

    √среднего — нижняя граница разброса для счётных данных (распределение Пуассона):
    без неё почти постоянный трафик давал бы огромные z на ровном месте.
    """
    p = cfg.params
    first_event = session.scalar(select(func.min(E.ts)))
    if first_event is None:
        return []
    minute = timedelta(minutes=1)
    base_n = p["baseline_minutes"]
    m0, m1 = _floor(tmin, 60), _floor(tmax, 60)
    data_start = _floor(first_event, 60)

    bucket = _bucket(60).label("bucket")
    rows = session.execute(
        select(bucket, func.count(), func.min(E.ts), func.max(E.ts))
        .where(E.ts >= m0 - base_n * minute, E.ts < m1 + minute)
        .group_by(bucket)
    ).all()
    counts = {b: c for b, c, _, _ in rows}
    spans = {b: (f, last) for b, _, f, last in rows}

    findings = []
    m = m0
    while m <= m1:
        x = counts.get(m, 0)
        if x >= p["min_requests"] and m - data_start >= timedelta(minutes=p["min_baseline_minutes"]):
            hist = [counts.get(m - k * minute, 0) for k in range(1, base_n + 1) if m - k * minute >= data_start]
            mean = sum(hist) / len(hist)
            std = math.sqrt(sum((h - mean) ** 2 for h in hist) / len(hist))
            z = (x - mean) / max(std, math.sqrt(mean), 1.0)
            if z >= p["z_threshold"]:
                first, last = spans[m]
                findings.append(Finding(
                    "R7", None, first, last, _iso(m), x, cfg.severity,
                    per_bucket={_iso(m): {"count": x, "mean": round(mean, 1), "std": round(std, 1), "z": round(z, 2)}},
                ))
        m += minute
    return findings


def _signatures(session: Session, rules: dict[str, RuleConfig], lo: int, hi: int) -> list[Finding]:
    """R4 и R5: проверка новых событий, группировка по источнику и минуте."""
    r4, r5 = rules["R4"], rules["R5"]
    if not (r4.enabled or r5.enabled):
        return []
    uri_hits: dict[tuple, list] = defaultdict(list)
    ua_hits: dict[tuple, list] = defaultdict(list)
    last_id = lo
    while True:
        rows = session.execute(
            select(*SAMPLE_COLUMNS, E.src_ip).where(E.id > last_id, E.id <= hi).order_by(E.id).limit(CHUNK)
        ).all()
        if not rows:
            break
        for ev in rows:
            key = (ev.src_ip, _floor(ev.ts, 60))
            if r4.enabled:
                hits = match_uri(ev.uri, r4.params["categories"])
                if hits:
                    uri_hits[key].append((ev, hits))
            if r5.enabled:
                found = match_user_agent(ev.user_agent, r5.params["scanners"], r5.params["clients"], r5.params["flag_empty"])
                if found:
                    ua_hits[key].append((ev, found))
        last_id = rows[-1].id

    findings = []
    for (src, minute), items in uri_hits.items():
        cats = Counter(cat for _, hits in items for cat, _ in hits)
        severity = r4.severity if set(cats) - LOW_IMPACT else _lower(r4.severity)
        samples = [
            {**_sample(ev), "decoded": normalize_uri(ev.uri), "matches": [{"category": c, "fragment": f} for c, f in hits]}
            for ev, hits in items[-5:]
        ]
        findings.append(Finding("R4", src, min(ev.ts for ev, _ in items), max(ev.ts for ev, _ in items),
                                _iso(minute), len(items), severity, "add", matches=dict(cats), samples=samples))
    for (src, minute), items in ua_hits.items():
        names = Counter(name for _, (_, name) in items)
        has_scanner = any(kind == "scanner" for _, (kind, _) in items)
        severity = r5.severity if has_scanner else "low"
        findings.append(Finding("R5", src, min(ev.ts for ev, _ in items), max(ev.ts for ev, _ in items),
                                _iso(minute), len(items), severity, "add", matches=dict(names),
                                samples=[_sample(ev) for ev, _ in items[-5:]],
                                extra={"user_agent": items[-1][0].user_agent}))
    return findings


# ---------- белый список ----------

def _whitelist(session: Session) -> list:
    nets = []
    for cidr in session.scalars(select(WhitelistEntry.cidr)):
        try:
            nets.append(ipaddress.ip_network(cidr, strict=False))
        except ValueError:
            continue
    return nets


def _is_whitelisted(ip: str, nets: list) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr.version == net.version and addr in net for net in nets)


# ---------- инциденты ----------

def describe(rule: str, d: dict[str, Any]) -> str:
    """Короткое человекочитаемое описание инцидента."""
    p = d.get("params", {})
    buckets = d.get("buckets", {})
    total = sum(buckets.values())
    peak = max(buckets.values(), default=0)
    if rule in ("R1", "R2", "R3"):
        forms = {
            "R1": ("запрос", "запроса", "запросов"),
            "R2": ("ответ 404", "ответа 404", "ответов 404"),
            "R3": ("ответ 401/403", "ответа 401/403", "ответов 401/403"),
        }[rule]
        return (f"Пик: {peak} {_plural(peak, *forms)} за {p.get('window_seconds')} с "
                f"(порог {p.get('threshold')}). Всего в инциденте: {total}.")
    matches = sorted(d.get("matches", {}).items(), key=lambda kv: -kv[1])
    if rule == "R4":
        cats = ", ".join(f"{CATEGORY_NAMES.get(c, c)} — {n}" for c, n in matches)
        return f"Признаки атак в URI: {cats}. Всего запросов: {total}."
    if rule == "R5":
        names = ", ".join(f"{name} — {n}" for name, n in matches)
        return f"Клиенты: {names}. Всего запросов: {total}."
    per = list(d.get("per_bucket", {}).values())
    if rule == "R6" and per:
        worst = max(per, key=lambda x: x["share"])
        return (f"Доля ошибок сервера (коды 500–599) до {worst['share']:.0%}: {worst['errors']} из {worst['total']} "
                f"за {p.get('window_seconds')} с (порог {p.get('min_share', 0):.0%}). Всего ошибок сервера: {total}.")
    if rule == "R7" and per:
        worst = max(per, key=lambda x: x["z"])
        return (f"Пик: {worst['count']} запросов в минуту при среднем {worst['mean']:.0f}; "
                f"z = {worst['z']:.1f} (порог {p.get('z_threshold', 0):g}).")
    return ""


def _apply(session: Session, f: Finding, rules: dict[str, RuleConfig]) -> bool:
    """Добавляет срабатывание в открытый инцидент или создаёт новый. True — инцидент создан."""
    gap = timedelta(seconds=config.DETECTOR_MERGE_GAP)
    q = select(Alert).where(
        Alert.rule_code == f.rule,
        Alert.status.in_(OPEN_STATUSES),
        Alert.window_end >= f.start - gap,
        Alert.window_start <= f.end + gap,
    )
    q = q.where(Alert.src_ip.is_(None)) if f.src_ip is None else q.where(Alert.src_ip == f.src_ip)
    alert = session.scalars(q.order_by(Alert.window_end.desc()).limit(1).with_for_update()).first()
    now = datetime.now(timezone.utc)

    created = alert is None
    if created:
        alert = Alert(rule_code=f.rule, src_ip=f.src_ip, severity=f.severity, title=RULES[f.rule].name,
                      description="", window_start=f.start, window_end=f.end, events_count=0, details={},
                      status="new", created_at=now, updated_at=now)
        session.add(alert)
        details: dict[str, Any] = {}
    else:
        details = deepcopy(alert.details or {})
        alert.window_start = min(alert.window_start, f.start)
        alert.window_end = max(alert.window_end, f.end)
        if SEVERITY_RANK[f.severity] > SEVERITY_RANK[alert.severity]:
            alert.severity = f.severity

    buckets = details.setdefault("buckets", {})
    buckets[f.bucket] = f.count if f.mode == "set" else buckets.get(f.bucket, 0) + f.count
    matches = details.setdefault("matches", {})
    for key, n in f.matches.items():
        matches[key] = matches.get(key, 0) + n
    seen = {s["id"] for s in details.get("samples", [])}
    merged = details.get("samples", []) + [s for s in f.samples if s["id"] not in seen]
    details["samples"] = sorted(merged, key=lambda s: s["ts"])[-MAX_SAMPLES:]
    details.setdefault("per_bucket", {}).update(f.per_bucket)
    details.update(f.extra)
    details["params"] = rules[f.rule].params  # пороги, при которых сработало правило

    alert.details = details
    alert.events_count = sum(buckets.values())
    alert.description = describe(f.rule, details)
    alert.updated_at = now
    if created:
        session.flush()
        session.add(AlertLog(alert_id=alert.id, ts=now, actor="detector", action="created",
                             message=f"Создан детектором: {f.rule} «{RULES[f.rule].name}»"))
    return created


# ---------- проход детектора ----------

def run_once(session: Session) -> RunResult:
    if not session.execute(text("SELECT pg_try_advisory_xact_lock(:id)"), {"id": LOCK_ID}).scalar():
        session.rollback()
        return RunResult(skipped=True)  # уже работает другой экземпляр детектора

    state = session.get(DetectorState, STATE_NAME)
    last_id = state.last_event_id if state else 0
    hi = session.scalar(select(func.max(E.id))) or 0
    if hi <= last_id:
        session.commit()
        return RunResult()

    new_events, tmin, tmax = session.execute(
        select(func.count(), func.min(E.ts), func.max(E.ts)).where(E.id > last_id, E.id <= hi)
    ).one()
    rules = load_rules(session)

    errors: list[str] = []

    def guarded(code: str, fn) -> Any:
        """Ошибка одного правила не останавливает остальные и не блокирует детектор.

        Правило выполняется в своей точке сохранения (SAVEPOINT): при ошибке откатывается
        только оно. Потеря связи с БД прерывает весь проход — его повторит общий цикл.
        """
        try:
            with session.begin_nested():
                return fn()
        except (OperationalError, InterfaceError):
            raise
        except Exception:  # noqa: BLE001
            log.exception("правило %s: ошибка, в этом проходе пропущено", code)
            errors.append(code)
            return None

    findings: list[Finding] = []
    if new_events:
        checks = [
            ("R1", lambda: _threshold(session, rules["R1"], tmin, tmax, None)),
            ("R2", lambda: _threshold(session, rules["R2"], tmin, tmax, E.status_code == 404)),
            ("R3", lambda: _threshold(session, rules["R3"], tmin, tmax, E.status_code.in_(rules["R3"].params["statuses"]))),
            ("R6", lambda: _share_5xx(session, rules["R6"], tmin, tmax)),
            ("R7", lambda: _zscore(session, rules["R7"], tmin, tmax)),
        ]
        for code, fn in checks:
            if rules[code].enabled:
                findings += guarded(code, fn) or []
        findings += guarded("R4/R5", lambda: _signatures(session, rules, last_id, hi)) or []

    nets = _whitelist(session)
    findings = [f for f in findings if f.src_ip is None or not _is_whitelisted(f.src_ip, nets)]
    findings.sort(key=lambda f: (f.start, f.rule))

    result = RunResult(new_events=new_events, findings=len(findings))
    for finding in findings:
        created = guarded(finding.rule, lambda f=finding: _apply(session, f, rules))
        if created is None:
            continue
        if created:
            result.created += 1
        else:
            result.updated += 1
    result.rule_errors = sorted(set(errors))

    now = datetime.now(timezone.utc)
    if state is None:
        session.add(DetectorState(name=STATE_NAME, last_event_id=hi, updated_at=now))
    else:
        state.last_event_id, state.updated_at = hi, now
    session.commit()
    return result


def rebuild(session: Session) -> None:
    """Удаляет все инциденты и сбрасывает прогресс: следующий проход проанализирует всё заново."""
    session.execute(delete(AlertLog))
    session.execute(delete(Alert))
    session.execute(delete(DetectorState))
    session.commit()


def purge_old_events(session: Session, days: int, batch: int = 10_000) -> int:
    """Удаляет события старше days дней пачками (без долгой блокировки таблицы). Возвращает число удалённых."""
    if days <= 0:
        return 0
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    removed = 0
    while True:
        # записи, загруженные из pcap, — осознанные эксперименты: их срок хранения не ограничиваем
        ids = select(E.id).where(E.ts < cutoff, ~E.sensor.startswith("pcap:")).limit(batch).scalar_subquery()
        count = session.execute(delete(E).where(E.id.in_(ids))).rowcount
        session.commit()
        removed += count
        if count < batch:
            return removed
