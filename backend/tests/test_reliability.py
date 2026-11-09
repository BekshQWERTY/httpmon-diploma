"""Надёжность: сервисы переживают сбои базы, ошибка одного правила не останавливает детектор."""
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.exc import OperationalError

from app import runtime
from app.api.deps import current_user
from app.db import get_session
from app.detector import engine as detector_engine
from app.detector.engine import run_once
from app.main import app
from tests.test_detector import add, alerts, not_found_burst


class Stop(BaseException):
    """Останавливает бесконечный цикл в тесте (не перехватывается как Exception)."""


def db_down():
    return OperationalError("SELECT 1", None, Exception("connection refused"))


def test_service_loop_survives_failures_and_recovers(monkeypatch, tmp_path):
    calls, pauses = [], []
    outcomes = [db_down(), RuntimeError("неожиданная ошибка"), None, Stop()]

    def step():
        outcome = outcomes[len(calls)]
        calls.append(outcome)
        if outcome is not None:
            raise outcome

    def fake_sleep(seconds):
        pauses.append(seconds)

    monkeypatch.setattr(runtime.time, "sleep", fake_sleep)
    monkeypatch.setattr(runtime, "HEARTBEAT_FILE", str(tmp_path / "heartbeat"))
    with pytest.raises(Stop):
        runtime.run_forever(step, 10, runtime.logging.getLogger("test"), "тест")
    assert len(calls) == 4
    assert pauses == [1.0, 2.0, 10]  # пауза растёт при сбоях (до 10 с), после успеха — обычный интервал
    assert (tmp_path / "heartbeat").exists()  # пульс обновлён только после успешного прохода


def test_failing_rule_does_not_stop_other_rules(session, monkeypatch):
    def broken(*_args, **_kwargs):
        raise ValueError("ошибка в правиле R7")
    monkeypatch.setattr(detector_engine, "_zscore", broken)
    add(session, not_found_burst(0, "10.8.0.1", 35))
    result = run_once(session)
    assert result.rule_errors == ["R7"]
    assert [a.rule_code for a in alerts(session)] == ["R2"]  # остальные правила отработали
    assert run_once(session).new_events == 0  # прогресс сохранён, события не проверяются повторно


def test_health_reports_database_state(api):
    resp = api.get("/api/health")
    assert resp.status_code == 200 and resp.json() == {"status": "ok", "database": "ok"}


class BrokenSession:
    def __getattr__(self, _name):
        def fail(*_args, **_kwargs):
            raise db_down()
        return fail


def test_database_outage_gives_clear_503(api):
    def broken_session():
        yield BrokenSession()
    app.dependency_overrides[get_session] = broken_session
    app.dependency_overrides[current_user] = lambda: object()
    client = TestClient(app, raise_server_exceptions=False)
    health = client.get("/api/health")
    assert health.status_code == 503 and health.json()["database"] == "unavailable"
    events = client.get("/api/events")
    assert events.status_code == 503 and "база данных" in events.json()["detail"]
    assert events.headers["retry-after"] == "5"
