import pytest

from app import config
from tests.conftest import bearer


def login(api, name, password):
    return api.post("/api/auth/login", json={"login": name, "password": password})


def test_data_endpoints_require_login(api):
    for path in ("/api/events", "/api/stats/summary", "/api/auth/me", "/api/auth/users"):
        assert api.get(path).status_code == 401
    assert api.get("/api/events", headers={"Authorization": "Bearer not-a-token"}).status_code == 401
    assert api.get("/api/health").status_code == 200


def test_login_and_me(api, admin):
    resp = login(api, "ADMIN", "Adm1n-Lab-Pass")  # логин не зависит от регистра
    assert resp.status_code == 200
    body = resp.json()
    assert body["token_type"] == "bearer" and body["user"]["role"] == "admin"
    me = api.get("/api/auth/me", headers={"Authorization": f"Bearer {body['access_token']}"}).json()
    assert me["login"] == "admin" and me["last_login_at"] is not None


def test_wrong_password_and_unknown_user_look_the_same(api, admin):
    wrong = login(api, "admin", "wrong-password")
    unknown = login(api, "nobody", "wrong-password")
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json()


def test_login_is_locked_after_failures(api, admin):
    for _ in range(config.LOGIN_MAX_FAILURES):
        assert login(api, "admin", "wrong-password").status_code == 401
    locked = login(api, "admin", "Adm1n-Lab-Pass")  # даже верный пароль не принимается
    assert locked.status_code == 429 and int(locked.headers["Retry-After"]) > 0


def test_registration_by_admin(api, admin, viewer):
    new_user = {"login": "operator", "password": "Shift-Duty-Pass-1", "role": "viewer"}
    assert api.post("/api/auth/register", json=new_user).status_code == 401
    assert api.post("/api/auth/register", json=new_user, headers=bearer(viewer)).status_code == 403

    created = api.post("/api/auth/register", json=new_user, headers=bearer(admin))
    assert created.status_code == 201 and created.json()["role"] == "viewer"
    assert "password_hash" not in created.json()
    assert api.post("/api/auth/register", json=new_user, headers=bearer(admin)).status_code == 409
    assert login(api, "operator", "Shift-Duty-Pass-1").status_code == 200

    users = api.get("/api/auth/users", headers=bearer(admin)).json()
    assert [u["login"] for u in users] == ["admin", "analyst", "operator"]
    assert api.get("/api/auth/users", headers=bearer(viewer)).status_code == 403


def test_self_registration_gives_only_viewer_role(api, monkeypatch):
    monkeypatch.setattr(config, "ALLOW_SELF_REGISTRATION", True)
    ok = api.post("/api/auth/register", json={"login": "student", "password": "Reader-Pass-001"})
    assert ok.status_code == 201 and ok.json()["role"] == "viewer"
    escalate = api.post("/api/auth/register", json={"login": "student2", "password": "Reader-Pass-002", "role": "admin"})
    assert escalate.status_code == 403


@pytest.mark.parametrize(
    ("login_name", "password"),
    [("ab", "Long-Enough-1"), ("bad login", "Long-Enough-1"), ("user1", "short"), ("user1", "my-user1-pass"),
     ("user1", "qwertyuiop"), ("user1", "aaaaaaaaaaaa")],
)
def test_password_and_login_policy(api, admin, login_name, password):
    resp = api.post("/api/auth/register", json={"login": login_name, "password": password}, headers=bearer(admin))
    assert resp.status_code == 422


def test_disabled_user_cannot_use_token(api, session, viewer):
    headers = bearer(viewer)
    viewer.is_active = False
    session.commit()
    assert api.get("/api/auth/me", headers=headers).status_code == 401
    assert login(api, "analyst", "Viewer-Lab-Pass-7").status_code == 401
