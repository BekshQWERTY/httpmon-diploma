"""Проверки исправлений по итогам аудита безопасности."""
import time
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import func, select

from app import config
from app.detector.engine import purge_old_events
from app.detector.signatures import match_uri
from app.ingest.service import insert_events
from app.ingest.zeek import parse_http_line
from app.models import HttpEvent
from app.security import HashingBusy, SlidingWindow, limits
from tests.conftest import bearer
from tests.test_detector import ev

ADMIN_PASS = "Adm1n-Lab-Pass"


def login(api, name="admin", password=ADMIN_PASS):
    return api.post("/api/auth/login", json={"login": name, "password": password})


def auth(token):
    return {"Authorization": f"Bearer {token}"}


# ---------- сеансы и пароли ----------

def test_logout_revokes_token(api, admin):
    token = login(api).json()["access_token"]
    assert api.get("/api/auth/me", headers=auth(token)).status_code == 200
    assert api.post("/api/auth/logout", headers=auth(token)).status_code == 204
    resp = api.get("/api/auth/me", headers=auth(token))
    assert resp.status_code == 401 and resp.json()["detail"] == "сеанс завершён, войдите снова"


def test_change_own_password(api, admin):
    old_token = login(api).json()["access_token"]
    wrong = api.post("/api/auth/password", headers=auth(old_token),
                     json={"current_password": "not-my-password", "new_password": "New-Strong-Pass-9"})
    assert wrong.status_code == 401
    weak = api.post("/api/auth/password", headers=auth(old_token),
                    json={"current_password": ADMIN_PASS, "new_password": "1234567890"})
    assert weak.status_code == 422

    ok = api.post("/api/auth/password", headers=auth(old_token),
                  json={"current_password": ADMIN_PASS, "new_password": "New-Strong-Pass-9"})
    assert ok.status_code == 200
    assert api.get("/api/auth/me", headers=auth(old_token)).status_code == 401  # старые токены отозваны
    assert api.get("/api/auth/me", headers=auth(ok.json()["access_token"])).status_code == 200
    assert login(api, password=ADMIN_PASS).status_code == 401
    assert login(api, password="New-Strong-Pass-9").status_code == 200


def test_admin_reset_and_role_change_revoke_tokens(api, admin, viewer):
    viewer_token = login(api, "analyst", "Viewer-Lab-Pass-7").json()["access_token"]
    resp = api.patch(f"/api/auth/users/{viewer.id}", headers=bearer(admin), json={"password": "Reset-By-Admin-42"})
    assert resp.status_code == 200
    assert api.get("/api/auth/me", headers=auth(viewer_token)).status_code == 401
    new_token = login(api, "analyst", "Reset-By-Admin-42").json()["access_token"]

    api.patch(f"/api/auth/users/{viewer.id}", headers=bearer(admin), json={"role": "admin"})
    assert api.get("/api/auth/me", headers=auth(new_token)).status_code == 401  # токен со старой ролью не действует


# ---------- подбор пароля и перегрузка ----------

def test_attempts_per_ip_are_limited(api, admin, monkeypatch):
    monkeypatch.setattr(limits, "attempts_ip", SlidingWindow(3, 60))
    for _ in range(3):
        assert login(api, f"user{_}", "wrong-password").status_code == 401  # разные логины, один IP
    blocked = login(api)
    assert blocked.status_code == 429 and "Retry-After" in blocked.headers


def test_distributed_guessing_locks_account(api, admin, monkeypatch):
    monkeypatch.setattr(limits, "failures_account", SlidingWindow(3, 900))
    for _ in range(3):
        assert login(api, password="wrong-password").status_code == 401
    assert login(api).status_code == 429


def test_hashing_overload_returns_503(api, admin, monkeypatch):
    def busy(*_):
        raise HashingBusy("занято")
    monkeypatch.setattr("app.api.auth.verify_password", busy)
    assert login(api).status_code == 503


def test_self_registration_is_rate_limited(api, monkeypatch):
    monkeypatch.setattr(config, "ALLOW_SELF_REGISTRATION", True)
    monkeypatch.setattr(limits, "registrations_ip", SlidingWindow(2, 3600))
    for i in range(2):
        assert api.post("/api/auth/register", json={"login": f"reader{i}", "password": "Reader-Pass-0042"}).status_code == 201
    assert api.post("/api/auth/register", json={"login": "reader9", "password": "Reader-Pass-0042"}).status_code == 429


def test_limiter_memory_is_bounded():
    limiter = SlidingWindow(5, 60, max_keys=100)
    for i in range(10_000):
        limiter.hit(f"login{i}|1.2.3.4")
    assert len(limiter._hits) == 100


# ---------- поверхность API ----------

def test_docs_and_schema_are_hidden(api):
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert api.get(path).status_code == 404


def test_security_headers(api):
    headers = api.get("/api/health").headers
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["x-frame-options"] == "DENY"
    assert headers["cache-control"] == "no-store"
    assert "default-src 'none'" in headers["content-security-policy"]


def test_large_body_is_rejected(api):
    resp = api.post("/api/auth/login", content=b'{"login":"' + b"a" * 100_000 + b'"}',
                    headers={"Content-Type": "application/json"})
    assert resp.status_code == 413


def test_long_query_params_are_rejected(client):
    assert client.get("/api/events", params={"q": "x" * 500}).status_code == 422
    assert client.get("/api/events", params={"page": 10**9}).status_code == 422


def test_whitelist_rejects_too_wide_networks(client):
    for cidr in ("0.0.0.0/0", "10.0.0.0/8", "::/0", "2001:db8::/32"):
        assert client.post("/api/whitelist", json={"cidr": cidr}).status_code == 422, cidr
    assert client.post("/api/whitelist", json={"cidr": "10.20.0.0/16"}).status_code == 201


# ---------- данные от атакующего ----------

BASE_REC = '"uid":"C1","id.orig_h":"10.0.0.1","id.resp_h":"10.0.0.2"'


@pytest.mark.parametrize(
    "line",
    [
        '{"ts":1794216401,' + BASE_REC + ',"id.orig_p":70000,"id.resp_p":80}',      # порт вне диапазона
        '{"ts":1e300,' + BASE_REC + ',"id.orig_p":1,"id.resp_p":80}',               # время за пределами
        '{"ts":"NaN",' + BASE_REC + ',"id.orig_p":1,"id.resp_p":80}',
        '{"ts":true,' + BASE_REC + ',"id.orig_p":1,"id.resp_p":80}',
        "[" * 100_000,                                                                # глубокая вложенность
    ],
)
def test_parser_rejects_poison_records(line):
    assert parse_http_line(line, "s") is None


def test_parser_sanitizes_fields():
    line = ('{"ts":1794216401,' + BASE_REC + ',"id.orig_p":1,"id.resp_p":80,"status_code":99999999999,'
            '"trans_depth":-5,"uri":"/\\ud800x' + "a" * 20_000 + '","user_agent":"\\udfff"}')
    e = parse_http_line(line, "s")
    assert e["status_code"] is None and e["trans_depth"] == 1
    assert len(e["uri"]) == config.MAX_FIELD_LENGTH and "\ud800" not in e["uri"]
    e["user_agent"].encode("utf-8")  # строка кодируется — вставка в БД не упадёт


def test_poison_row_does_not_stop_batch(session):
    rows = [ev(0, i, "10.6.0.1") for i in range(5)]
    rows[2]["status_code"] = 2**40  # PostgreSQL отвергнет: integer out of range
    assert insert_events(session, rows) == 4
    session.commit()
    assert session.scalar(select(func.count()).select_from(HttpEvent)) == 4


@pytest.mark.parametrize(
    "payload",
    ["union " + "/**/" * 5000 + "x", "union " + "/*" * 5000 + "x", "' or " + "'a" * 5000, "%25" * 20000],
)
def test_signatures_resist_redos(payload):
    started = time.perf_counter()
    match_uri(payload)
    assert time.perf_counter() - started < 0.5


@pytest.mark.parametrize(
    "uri",
    ["/api/search?q=1%27%20UNION/**/SELECT%20NULL--", "/api/search?q=1%27%20UNION%0ASELECT%201", "/x?q=1'+or+1=1"],
)
def test_comment_and_whitespace_evasion_is_detected(uri):
    assert ("sqli" in {c for c, _ in match_uri(uri)})


# ---------- срок хранения ----------

def test_retention_keeps_recent_and_pcap_events(session):
    old = datetime.now(timezone.utc) - timedelta(days=200)
    recent = datetime.now(timezone.utc) - timedelta(days=1)
    rows = [ev(0, i, "10.7.0.1") for i in range(4)]
    rows[0]["ts"], rows[1]["ts"], rows[2]["ts"] = old, old, recent
    rows[1]["sensor"] = "pcap:experiment"
    insert_events(session, rows)
    session.commit()
    assert purge_old_events(session, 90) == 1
    assert session.scalar(select(func.count()).select_from(HttpEvent)) == 3
