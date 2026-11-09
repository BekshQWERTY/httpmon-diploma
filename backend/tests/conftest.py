"""Общие фикстуры.

Интеграционные тесты работают с отдельной базой PostgreSQL из TEST_DATABASE_URL
(в стенде это httpmon_test). Без неё запускаются только модульные тесты.
"""
import os

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from app import models  # noqa: F401
from app.db import Base, get_session
from app.main import app
from app.security import create_token, login_limiter
from app.users import create_user

TEST_DATABASE_URL = os.getenv("TEST_DATABASE_URL")


@pytest.fixture(scope="session")
def engine():
    if not TEST_DATABASE_URL:
        pytest.skip("TEST_DATABASE_URL не задан: интеграционные тесты пропущены")
    eng = create_engine(TEST_DATABASE_URL)
    Base.metadata.drop_all(eng)
    Base.metadata.create_all(eng)
    yield eng
    eng.dispose()


@pytest.fixture
def session(engine):
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    with factory() as s:
        yield s
    with engine.begin() as conn:
        conn.execute(text("TRUNCATE http_events, ingest_state, users, alerts, alert_log, rule_overrides, "
                          "whitelist, detector_state RESTART IDENTITY CASCADE"))


@pytest.fixture
def api(engine, session):
    """Клиент без токена. Lifespan не запускается: тесты не трогают рабочую БД."""
    factory = sessionmaker(bind=engine, expire_on_commit=False)

    def override():
        with factory() as s:
            yield s

    app.dependency_overrides[get_session] = override
    login_limiter.clear()
    yield TestClient(app)
    app.dependency_overrides.clear()
    login_limiter.clear()


def bearer(user) -> dict[str, str]:
    token, _ = create_token(user.id, user.role)
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def admin(session):
    return create_user(session, "admin", "Adm1n-Lab-Pass", "admin")


@pytest.fixture
def viewer(session):
    return create_user(session, "analyst", "Viewer-Lab-Pass-7", "viewer")


@pytest.fixture
def client(api, admin):
    """Клиент, вошедший как администратор."""
    api.headers.update(bearer(admin))
    return api
