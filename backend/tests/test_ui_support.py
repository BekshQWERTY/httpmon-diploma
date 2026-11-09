"""Эндпоинты, которые нужны веб-интерфейсу: экспорт CSV, период инцидентов, пользователи, настройки входа."""
import csv
import io
from datetime import timedelta

from app import config
from app.detector.engine import run_once
from tests.conftest import bearer
from tests.test_detector import BASE, add, ev, not_found_burst


def test_csv_export_respects_filters_and_escapes_formulas(client, session):
    add(session, [
        ev(0, 1, "10.4.0.1", "/api/products"),
        ev(0, 2, "10.4.0.1", "=HYPERLINK(\"http://x\")", 404),
        ev(0, 3, "10.4.0.2", "/", ua="-curl"),
    ])
    resp = client.get("/api/events/export.csv", params={"src_ip": "10.4.0.1"})
    assert resp.status_code == 200 and resp.headers["content-type"].startswith("text/csv")
    assert "attachment" in resp.headers["content-disposition"]
    text = resp.content.decode("utf-8")
    assert text.startswith("﻿")
    rows = list(csv.DictReader(io.StringIO(text.lstrip("﻿"))))
    assert len(rows) == 2 and rows[0]["uri"] == "'=HYPERLINK(\"http://x\")"
    only_404 = client.get("/api/events/export.csv", params={"status": "404"}).content.decode()
    assert only_404.count("\n") == 2  # заголовок + одна строка


def test_csv_export_requires_login(api):
    assert api.get("/api/events/export.csv").status_code == 401


def test_alerts_filtered_by_period(client, session):
    add(session, not_found_burst(0, "10.1.1.1", 35) + not_found_burst(60, "10.1.1.2", 35))
    run_once(session)
    everything = client.get("/api/alerts", params={"status": "all"}).json()
    assert everything["total"] == 2
    first_hour = client.get("/api/alerts", params={
        "status": "all", "from": BASE.isoformat(), "to": (BASE + timedelta(minutes=30)).isoformat()}).json()
    assert [a["src_ip"] for a in first_hour["items"]] == ["10.1.1.1"] and first_hour["counts"]["all"] == 1


def test_auth_config(api, monkeypatch):
    assert api.get("/api/auth/config").json() == {"self_registration": False}
    monkeypatch.setattr(config, "ALLOW_SELF_REGISTRATION", True)
    assert api.get("/api/auth/config").json() == {"self_registration": True}


def test_user_management(api, admin, viewer):
    url = f"/api/auth/users/{viewer.id}"
    assert api.patch(url, json={"role": "admin"}, headers=bearer(viewer)).status_code == 403

    promoted = api.patch(url, json={"role": "admin"}, headers=bearer(admin))
    assert promoted.status_code == 200 and promoted.json()["role"] == "admin"
    disabled = api.patch(url, json={"is_active": False, "role": "viewer"}, headers=bearer(admin)).json()
    assert disabled["is_active"] is False and disabled["role"] == "viewer"

    assert api.patch(f"/api/auth/users/{admin.id}", json={"is_active": False}, headers=bearer(admin)).status_code == 409
    assert api.patch(f"/api/auth/users/{admin.id}", json={"role": "viewer"}, headers=bearer(admin)).status_code == 409
    assert api.patch("/api/auth/users/999", json={"is_active": True}, headers=bearer(admin)).status_code == 404
