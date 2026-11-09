"""HTTP-монитор: REST API для веб-интерфейса."""
import logging
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.exc import InterfaceError, OperationalError
from sqlalchemy.orm import Session

from . import config
from .api import alerts, auth, events, rules, stats
from .db import SessionLocal, engine, get_session, init_db, wait_for_db
from .users import ensure_initial_admin

log = logging.getLogger("api")

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",  # ответы API содержат данные мониторинга — не кэшировать
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "Cross-Origin-Resource-Policy": "same-origin",
}


@asynccontextmanager
async def lifespan(_: FastAPI):
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    wait_for_db(engine)
    init_db(engine)
    with SessionLocal() as session:
        ensure_initial_admin(session)
    if config.JWT_SECRET_GENERATED:
        log.warning("JWT_SECRET не задан: используется случайный ключ, токены сбросятся при перезапуске")
    if config.ENABLE_DOCS:
        log.warning("Swagger включён (ENABLE_DOCS=true): схема API доступна без входа")
    yield


app = FastAPI(
    title="HTTP-монитор API",
    version="0.2.0",
    description="Мониторинг и анализ HTTP-трафика на основе журналов сетевого анализатора Zeek.",
    lifespan=lifespan,
    docs_url="/docs" if config.ENABLE_DOCS else None,
    redoc_url=None,
    openapi_url="/openapi.json" if config.ENABLE_DOCS else None,
)

if config.CORS_ORIGINS:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=config.CORS_ORIGINS,
        allow_methods=["GET", "POST", "PATCH", "DELETE"],
        allow_headers=["Authorization", "Content-Type"],
    )


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    # Тела запросов API маленькие (вход, комментарий, настройки) — большое тело отклоняем сразу
    length = request.headers.get("content-length")
    if length is not None and (not length.isdigit() or int(length) > config.MAX_BODY_BYTES):
        return JSONResponse({"detail": "слишком большой запрос"}, status_code=413)
    if request.method in ("POST", "PUT", "PATCH") and length is None and "chunked" in request.headers.get("transfer-encoding", ""):
        return JSONResponse({"detail": "нужен заголовок Content-Length"}, status_code=411)
    response = await call_next(request)
    if request.url.path.startswith("/api/"):
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
    return response


app.include_router(auth.router)
app.include_router(events.router)
app.include_router(stats.router)
app.include_router(alerts.router)
app.include_router(rules.router)
app.include_router(rules.whitelist_router)


@app.exception_handler(OperationalError)
@app.exception_handler(InterfaceError)
async def database_unavailable(_: Request, exc: Exception) -> JSONResponse:
    # Потеря связи с PostgreSQL: понятный ответ 503 вместо «Internal Server Error».
    # Интерфейс покажет сообщение и сам повторит запрос при следующем обновлении.
    log.warning("база данных недоступна: %s", str(getattr(exc, "orig", exc)).strip().splitlines()[0][:160])
    return JSONResponse({"detail": "база данных временно недоступна, повторите попытку"}, status_code=503,
                        headers={"Retry-After": "5", **SECURITY_HEADERS})


@app.get("/api/health", tags=["Служебное"], summary="Проверка доступности API и базы данных")
def health(session: Session = Depends(get_session)) -> JSONResponse:
    try:
        session.execute(text("SELECT 1"))
    except (OperationalError, InterfaceError):
        return JSONResponse({"status": "degraded", "database": "unavailable"}, status_code=503)
    return JSONResponse({"status": "ok", "database": "ok"})
