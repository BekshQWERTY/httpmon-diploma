"""Инструменты экспериментов: оценка обнаружения и замер производительности."""
from datetime import timedelta

import pytest

from app.bench import ENDPOINTS, render as render_bench, run_size, synth_log
from app.detector.engine import run_once
from app.evaluate import evaluate, load_scenarios, render
from tests.test_detector import BASE, add, ev, not_found_burst


def write_csv(tmp_path, rows, sep=";"):
    path = tmp_path / "scenarios.csv"
    lines = [sep.join(["name", "src_ip", "start", "end", "expected"])] + [sep.join(r) for r in rows]
    path.write_text("﻿" + "\n".join(lines), encoding="utf-8")  # как сохраняет Excel
    return str(path)


def iso(minutes):
    return (BASE + timedelta(minutes=minutes)).isoformat()


def test_load_scenarios(tmp_path):
    path = write_csv(tmp_path, [
        ["Нормальный трафик", "10.5.0.2", iso(0), iso(10), "-"],
        ["Перебор", "*", iso(0), iso(3), "r2 R5"],
    ])
    normal, attack = load_scenarios(path)
    assert normal.is_normal and normal.src_ip == "10.5.0.2"
    assert attack.expected == {"R2", "R5"} and attack.src_ip is None


@pytest.mark.parametrize(
    ("row", "message"),
    [
        (["x", "1.1.1.1", "2026-11-20T10:00:00", iso(1), "R2"], "часовой пояс"),
        (["x", "1.1.1.1", iso(5), iso(1), "R2"], "позже"),
        (["x", "1.1.1.1", iso(0), iso(1), "R9"], "неизвестные правила"),
        (["x", "1.1.1.1", "вчера", iso(1), "R2"], "ISO 8601"),
    ],
)
def test_scenario_errors(tmp_path, row, message):
    with pytest.raises(ValueError, match=message):
        load_scenarios(write_csv(tmp_path, [row], sep=","))


def test_evaluate_detection_and_false_positives(session, tmp_path):
    add(session, not_found_burst(0, "10.5.0.1", 35))
    add(session, [ev(0, i * 5, "10.5.0.2", "/api/products") for i in range(10)])
    add(session, [ev(0, i * 5, "10.5.0.3", "/api/login", 401, "POST") for i in range(5)])
    run_once(session)

    scenarios = load_scenarios(write_csv(tmp_path, [
        ["Перебор директорий", "10.5.0.1", iso(0), iso(2), "R2"],
        ["Обычная работа", "10.5.0.2", iso(0), iso(10), "-"],
        ["Подбор пароля (слабый)", "10.5.0.3", iso(0), iso(2), "R3"],
    ]))
    attack, normal, missed = evaluate(session, scenarios)
    assert attack.detected and attack.events == 35 and attack.ttd_seconds is not None
    assert normal.detected is None and normal.alert_ids == [] and normal.events == 10
    assert missed.detected is False  # 5 ответов 401 — ниже порога R3

    report = render([attack, normal, missed])
    assert "Обнаружено сценариев атак: **1 из 2**" in report
    assert "ложных инцидентов: **0**" in report
    assert "**не обнаружено**" in report


def test_synthetic_log_is_normal_traffic(tmp_path):
    path = tmp_path / "http.log"
    synth_log(str(path), 2000)
    lines = path.read_text().splitlines()
    assert len(lines) == 2000 and '"uid": "B00000000000000000"' in lines[0]


def test_bench_smoke(engine, session):  # session — чтобы после теста таблицы очистились
    result = run_size(engine, 600, repeats=1)
    assert result["inserted"] == 600 and result["ingest_s"] > 0
    assert len(result["latencies"]) == len(ENDPOINTS)
    report = render_bench([result], {"cpu": "x", "cores": "1", "mem": "1 ГБ", "pg": "16", "python": "3.12"}, 1)
    assert "| 600 |" in report and "Время ответа API" in report
