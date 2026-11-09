"""HTTP-монитор: REST API для веб-интерфейса."""
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from . import config
from .api import alerts, auth, events, rules, stats
from .db import SessionLocal, engine, init_db, wait_for_db
from .users import ensure_initial_admin

log = logging.getLogger("api")


@asynccontextmanager
async def lifespan(_: FastAPI):
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    wait_for_db(engine)
    init_db(engine)
    with SessionLocal() as session:
        ensure_initial_admin(session)
    if config.JWT_SECRET_GENERATED:
        log.warning("JWT_SECRET не задан: используется случайный ключ, токены сбросятся при перезапуске")
    yield


app = FastAPI(
    title="HTTP-монитор API",
    version="0.1.0",
    description="Мониторинг и анализ HTTP-трафика на основе журналов сетевого анализатора Zeek.",
    lifespan=lifespan,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=config.CORS_ORIGINS,
    allow_methods=["GET", "POST", "PATCH"],
    allow_headers=["Authorization", "Content-Type"],
)
app.include_router(auth.router)
app.include_router(events.router)
app.include_router(stats.router)
app.include_router(alerts.router)
app.include_router(rules.router)
app.include_router(rules.whitelist_router)


@app.get("/api/health", tags=["Служебное"], summary="Проверка доступности")
def health() -> dict[str, str]:
    return {"status": "ok"}
