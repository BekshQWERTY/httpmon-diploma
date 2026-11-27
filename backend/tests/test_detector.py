"""Детектор на синтетических событиях: каждое правило, склейка, белый список."""
from datetime import datetime, timedelta, timezone
from itertools import count

import pytest
from sqlalchemy import select

from app.detector.engine import run_once
from app.ingest.service import insert_events
from app.models import Alert, AlertLog, RuleOverride, WhitelistEntry

BASE = datetime(2026, 11, 9, 9, 0, tzinfo=timezone.utc)
BROWSER = "Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0"
_seq = count(1)


def ev(minute, second, src, uri="/", status=200, method="GET", ua=BROWSER):
    n = next(_seq)
    return {
        "ts": BASE + timedelta(minutes=minute, seconds=second), "uid": f"T{n:017d}", "trans_depth": 1,
        "src_ip": src, "src_port": 1024 + n % 60000, "dst_ip": "172.28.0.10", "dst_port": 80,
        "method": method, "host": "shop.lab", "uri": uri, "referrer": None, "user_agent": ua,
        "http_version": "1.1", "status_code": status, "status_msg": None,
        "request_body_len": 0, "response_body_len": 10, "sensor": "test",
    }


def add(session, events):
    insert_events(session, events)
    session.commit()


def not_found_burst(minute, src, n):
    return [ev(minute, i * 50 / n, src, f"/missing-{minute}-{i}", 404) for i in range(n)]


def alerts(session, rule=None):
    q = select(Alert).order_by(Alert.id)
    if rule:
        q = q.where(Alert.rule_code == rule)
    session.expire_all()
    return list(session.scalars(q))


def test_r2_burst_of_404_is_one_incident_that_grows(session):
    add(session, not_found_burst(0, "10.1.1.1", 35))
    result = run_once(session)
    assert (result.new_events, result.created) == (35, 1)

    [alert] = alerts(session)
    assert (alert.rule_code, alert.src_ip, alert.severity, alert.status, alert.events_count) == ("R2", "10.1.1.1", "high", "new", 35)
    assert "Пик: 35 ответов 404 за 60 с (порог 30)" in alert.description
    assert len(alert.details["samples"]) == 5
    assert session.scalar(select(AlertLog.action).where(AlertLog.alert_id == alert.id)) == "created"

    assert run_once(session).new_events == 0  # повторный проход ничего не меняет

    add(session, not_found_burst(1, "10.1.1.1", 40))
    run_once(session)
    [alert] = alerts(session)
    assert alert.events_count == 75 and alert.window_end >= BASE + timedelta(minutes=1)


def test_below_threshold_is_quiet(session):
    add(session, not_found_burst(0, "10.1.1.1", 29))
    run_once(session)
    assert alerts(session) == []


def test_r3_failed_logins(session):
    add(session, [ev(i // 5, (i % 5) * 10, "10.1.1.2", "/api/login", 401, "POST") for i in range(12)])
    run_once(session)
    [alert] = alerts(session, "R3")
    assert alert.events_count == 12 and alert.details["user_agent"] == BROWSER


def test_r1_request_flood(session):
    add(session, [ev(0, i * 0.19, "10.1.1.3") for i in range(310)])
    run_once(session)
    [alert] = alerts(session, "R1")
    assert alert.events_count == 310 and alert.severity == "medium"


def test_r4_r5_signatures(session):
    add(session, [
        ev(0, 1, "10.1.1.4", "/api/search?q=1%27%20UNION%20SELECT%20NULL--", 500, ua="sqlmap/1.8.11"),
        ev(0, 2, "10.1.1.4", "/api/search?q=1", 200, ua="sqlmap/1.8.11"),
        ev(0, 3, "10.1.1.5", "/api/products?page=2"),
        ev(0, 4, "10.1.1.6", "/api/health", ua="curl/8.5.0"),
    ])
    run_once(session)

    [r4] = alerts(session, "R4")
    assert (r4.src_ip, r4.severity, r4.events_count, r4.details["matches"]) == ("10.1.1.4", "high", 1, {"sqli": 1})
    sample = r4.details["samples"][0]
    assert "union select" in sample["decoded"] and sample["matches"][0]["category"] == "sqli"

    r5 = {a.src_ip: a for a in alerts(session, "R5")}
    assert set(r5) == {"10.1.1.4", "10.1.1.6"}
    assert (r5["10.1.1.4"].severity, r5["10.1.1.4"].events_count) == ("medium", 2)
    assert r5["10.1.1.6"].severity == "low"  # обычный консольный клиент — низкий уровень


def test_r6_share_of_5xx(session):
    add(session, [ev(0, i, f"10.2.0.{i % 5}", "/api/search?q=x", 500 if i % 3 == 0 else 200) for i in range(30)])
    run_once(session)
    [alert] = alerts(session, "R6")
    assert alert.src_ip is None and alert.events_count == 10
    assert "Доля ошибок сервера (коды 500–599) до 33%" in alert.description


def test_r7_spike_against_baseline(session):
    baseline = [ev(m, i * 1.1, f"10.3.0.{i % 10}") for m in range(60) for i in range(45 if m % 2 else 55)]
    add(session, baseline)
    run_once(session)
    assert alerts(session, "R7") == []  # ровный трафик — без тревог

    add(session, [ev(60, i * 0.25, f"10.3.0.{i % 10}") for i in range(200)])
    run_once(session)
    [alert] = alerts(session, "R7")
    peak = next(iter(alert.details["per_bucket"].values()))
    assert peak["count"] == 200 and peak["mean"] == 50 and peak["z"] > 3


def test_whitelist_and_disabled_rule(session):
    now = BASE
    session.add(WhitelistEntry(cidr="10.9.0.0/16", comment="мониторинг", created_at=now, created_by="test"))
    session.add(RuleOverride(code="R2", enabled=False, params={}, updated_at=now, updated_by="test"))
    session.commit()
    add(session, not_found_burst(0, "10.9.1.1", 35) + [ev(0, 5, "10.9.1.1", "/.env", 404)])
    run_once(session)
    assert alerts(session) == []

    session.delete(session.get(RuleOverride, "R2"))
    session.commit()
    add(session, not_found_burst(1, "10.1.1.7", 35))
    run_once(session)
    assert [a.src_ip for a in alerts(session)] == ["10.1.1.7"]


def test_activity_after_closing_creates_new_incident(session):
    add(session, not_found_burst(0, "10.1.1.8", 35))
    run_once(session)
    [first] = alerts(session)
    first.status = "closed"
    session.commit()

    add(session, not_found_burst(1, "10.1.1.8", 35))
    run_once(session)
    assert [(a.status, a.events_count) for a in alerts(session)] == [("closed", 35), ("new", 35)]


def test_separate_bursts_are_separate_incidents(session):
    add(session, not_found_burst(0, "10.1.1.9", 35) + not_found_burst(30, "10.1.1.9", 35))
    run_once(session)
    assert len(alerts(session, "R2")) == 2  # разрыв 30 минут больше DETECTOR_MERGE_GAP


def test_late_data_from_pcap_is_analyzed(session):
    add(session, [ev(120, 0, "10.1.2.1")])
    run_once(session)
    add(session, not_found_burst(0, "10.1.2.2", 35))  # события «из прошлого», загружены позже
    run_once(session)
    [alert] = alerts(session, "R2")
    assert alert.window_start < BASE + timedelta(minutes=1)


@pytest.mark.parametrize("n", [1, 3])
def test_runs_are_idempotent(session, n):
    add(session, not_found_burst(0, "10.1.3.1", 35))
    for _ in range(n):
        run_once(session)
    [alert] = alerts(session)
    assert alert.events_count == 35
