import pytest

from app.detector.engine import run_once
from tests.conftest import bearer
from tests.test_detector import add, not_found_burst


@pytest.fixture
def incident(session):
    add(session, not_found_burst(0, "10.1.1.1", 35))
    run_once(session)
    return 1


def test_list_and_counts(client, incident):
    body = client.get("/api/alerts").json()
    assert body["total"] == 1 and body["counts"]["new"] == 1 and body["counts"]["open"] == 1
    item = body["items"][0]
    assert (item["rule_code"], item["rule_name"], item["src_ip"]) == ("R2", "Всплеск ответов 404", "10.1.1.1")
    assert client.get("/api/alerts", params={"status": "closed"}).json()["total"] == 0
    assert client.get("/api/alerts", params={"rule": "r2"}).json()["total"] == 1


def test_detail_links_to_its_requests(client, incident):
    detail = client.get(f"/api/alerts/{incident}").json()
    assert detail["log"][0]["actor"] == "detector"
    assert detail["events_filter"]["status"] == "404" and detail["events_filter"]["src_ip"] == "10.1.1.1"
    events = client.get("/api/events", params=detail["events_filter"]).json()
    assert events["total"] == 35  # фильтр инцидента находит ровно его запросы
    assert client.get("/api/alerts/999").status_code == 404


def test_status_workflow(client, viewer, incident):
    url = f"/api/alerts/{incident}"
    assert client.patch(url, json={"status": "in_progress"}, headers=bearer(viewer)).status_code == 403

    taken = client.patch(url, json={"status": "in_progress", "comment": "смотрю"}).json()
    assert taken["status"] == "in_progress"
    assert taken["log"][-1]["message"] == "Статус: Новый → В работе. Комментарий: смотрю"
    assert taken["log"][-1]["actor"] == "admin"

    assert client.patch(url, json={"status": "new"}).status_code == 409
    assert client.patch(url, json={"status": "closed"}).json()["status"] == "closed"
    assert client.patch(url, json={"status": "new"}).json()["status"] == "new"  # открыть снова


def test_false_positive_adds_source_to_whitelist(client, incident):
    url = f"/api/alerts/{incident}"
    assert client.patch(url, json={"status": "closed", "whitelist_source": True}).status_code == 422
    done = client.patch(url, json={"status": "false_positive", "whitelist_source": True}).json()
    assert done["status"] == "false_positive" and "белый список" in done["log"][-1]["message"]
    assert [w["cidr"] for w in client.get("/api/whitelist").json()] == ["10.1.1.1/32"]


def test_rules_settings(client, viewer):
    rules = {r["code"]: r for r in client.get("/api/rules").json()}
    assert len(rules) == 7 and rules["R2"]["params"]["threshold"] == 30 and rules["R2"]["enabled"]

    changed = client.patch("/api/rules/r2", json={"params": {"threshold": 50}, "severity": "medium"}).json()
    assert changed["params"]["threshold"] == 50 and changed["severity"] == "medium"
    assert changed["defaults"]["threshold"] == 30

    invalid = [
        ("R2", {"nope": 1}),                     # нет такого параметра
        ("R2", {"threshold": "много"}),          # не число
        ("R2", {"threshold": 0}),                # вне допустимых границ
        ("R4", {"categories": ["sqli", "magic"]}),
        ("R7", {"min_baseline_minutes": 120}),   # больше baseline_minutes
    ]
    for code, params in invalid:
        assert client.patch(f"/api/rules/{code}", json={"params": params}).status_code == 422, (code, params)
    assert client.patch("/api/rules/R9", json={"enabled": False}).status_code == 404
    assert client.patch("/api/rules/R2", json={"enabled": False}, headers=bearer(viewer)).status_code == 403

    reset = client.patch("/api/rules/R2", json={"reset": True}).json()
    assert reset["params"]["threshold"] == 30 and reset["severity"] == "high"


def test_whitelist_api(client, viewer):
    created = client.post("/api/whitelist", json={"cidr": "192.168.0.7/24", "comment": "офис"})
    assert created.status_code == 201 and created.json()["cidr"] == "192.168.0.0/24"
    assert client.post("/api/whitelist", json={"cidr": "192.168.0.0/24"}).status_code == 409
    assert client.post("/api/whitelist", json={"cidr": "не адрес"}).status_code == 422
    assert client.post("/api/whitelist", json={"cidr": "10.0.0.1"}, headers=bearer(viewer)).status_code == 403
    assert client.delete(f"/api/whitelist/{created.json()['id']}").status_code == 204
    assert client.get("/api/whitelist").json() == []
