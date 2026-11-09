from datetime import datetime, timedelta, timezone

import pytest

from app.ingest.service import ingest_new_lines, insert_events

BASE = datetime(2026, 11, 9, 9, 0, tzinfo=timezone.utc)


def event(i, minute, src, method, uri, code, ua="Mozilla/5.0 Firefox/132.0"):
    return {
        "ts": BASE + timedelta(minutes=minute, seconds=i % 60), "uid": f"C{i:017d}", "trans_depth": 1,
        "src_ip": src, "src_port": 40000 + i, "dst_ip": "172.28.0.10", "dst_port": 80,
        "method": method, "host": "shop.lab", "uri": uri, "referrer": None, "user_agent": ua,
        "http_version": "1.1", "status_code": code, "status_msg": None,
        "request_body_len": 0, "response_body_len": 100, "sensor": "test",
    }


@pytest.fixture
def seeded(session):
    """3 минуты трафика: 30×200, 5×404, 4×401, 1×500, 1×304 — всего 41 запрос с 3 адресов."""
    events, i = [], 0
    for minute in range(3):
        for k in range(10):
            events.append(event(i, minute, "172.28.0.21", "GET", f"/api/products?page={k}", 200))
            i += 1
    for k in range(5):
        events.append(event(i, 1, "172.28.0.30", "GET", f"/missing-{k}", 404))
        i += 1
    for _ in range(4):
        events.append(event(i, 2, "172.28.0.31", "POST", "/api/login", 401, ua="python-requests/2.32.3"))
        i += 1
    events.append(event(i, 2, "172.28.0.21", "GET", "/api/search?q=x", 500))
    events.append(event(i + 1, 2, "172.28.0.21", "GET", "/static/app.css", 304))
    assert insert_events(session, events) == 41
    session.commit()
    return events


def test_list_sorted_and_paginated(client, seeded):
    body = client.get("/api/events", params={"size": 10}).json()
    assert body["total"] == 41 and len(body["items"]) == 10 and body["page"] == 1
    times = [item["ts"] for item in body["items"]]
    assert times == sorted(times, reverse=True)
    last_page = client.get("/api/events", params={"size": 10, "page": 5}).json()
    assert len(last_page["items"]) == 1


@pytest.mark.parametrize(
    ("params", "expected"),
    [
        ({"status": "4xx"}, 9),
        ({"status": "404"}, 5),
        ({"method": "post"}, 4),
        ({"q": "python-requests"}, 4),
        ({"q": "172.28.0.30"}, 5),
        ({"uri_contains": "PRODUCTS"}, 30),
        ({"src_ip": "172.28.0.21", "status": "5xx"}, 1),
        ({"from": (BASE + timedelta(minutes=1)).isoformat(), "to": (BASE + timedelta(minutes=2)).isoformat()}, 15),
    ],
)
def test_filters(client, seeded, params, expected):
    assert client.get("/api/events", params=params).json()["total"] == expected


def test_bad_status_filter(client, seeded):
    assert client.get("/api/events", params={"status": "abc"}).status_code == 422


def test_single_event(client, seeded):
    first = client.get("/api/events", params={"size": 1}).json()["items"][0]
    assert client.get(f"/api/events/{first['id']}").json()["uid"] == first["uid"]
    assert client.get("/api/events/999999").status_code == 404


def test_summary(client, seeded):
    s = client.get("/api/stats/summary").json()
    assert (s["total"], s["unique_src"], s["errors_4xx"], s["errors_5xx"]) == (41, 3, 9, 1)
    assert s["share_4xx"] == pytest.approx(9 / 41)


def test_timeline_by_minute(client, seeded):
    points = client.get("/api/stats/timeline", params={"interval": 60}).json()
    assert [(p["c2xx"], p["c3xx"], p["c4xx"], p["c5xx"]) for p in points] == [(10, 0, 0, 0), (10, 0, 5, 0), (10, 1, 4, 1)]
    assert points[0]["bucket"].startswith("2026-11-09T09:00:00")


def test_top_paths_ignore_query_string(client, seeded):
    top = client.get("/api/stats/top", params={"field": "path", "limit": 3}).json()
    assert top[0] == {"value": "/api/products", "count": 30, "errors": 0}
    sources = client.get("/api/stats/top", params={"field": "src_ip", "limit": 1}).json()
    assert sources == [{"value": "172.28.0.21", "count": 32, "errors": 1}]


def test_status_codes(client, seeded):
    codes = client.get("/api/stats/status-codes").json()
    assert codes[0] == {"status_code": 200, "count": 30}
    assert {c["status_code"]: c["count"] for c in codes}[401] == 4


def test_repeated_insert_is_ignored(session, seeded):
    assert insert_events(session, seeded) == 0


def test_ingest_file_continues_from_saved_position(session, tmp_path):
    log = tmp_path / "http.log"
    line = '{{"ts":1794216401.{n},"uid":"CF{n}","id.orig_h":"10.0.0.1","id.orig_p":1,"id.resp_h":"10.0.0.2","id.resp_p":80,"status_code":200}}\n'
    log.write_text("".join(line.format(n=n) for n in range(3)))
    assert ingest_new_lines(session, str(log), "file-test") == (3, 3)
    assert ingest_new_lines(session, str(log), "file-test") == (0, 0)
    with log.open("a") as f:
        f.write(line.format(n=3))
    assert ingest_new_lines(session, str(log), "file-test") == (1, 1)
