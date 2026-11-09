"""Замеры производительности для главы 3: загрузка журнала, анализ детектором, время ответа API.

    docker compose run --rm --no-deps -e BENCH_DATABASE_NAME=httpmon_test \\
      api python -m app.bench --sizes 10000 100000 1000000 > docs/results/benchmark.md

ВНИМАНИЕ: база BENCH_DATABASE_NAME полностью очищается перед каждым замером.
Рабочую базу стенда указать нельзя — скрипт откажется работать.

Журнал синтетический и «нормальный»: 200 источников, около 150 запросов в минуту,
распределение кодов как у обычного сайта. Детектор на нём почти не срабатывает,
поэтому замер показывает стоимость самого анализа.
"""
import argparse
import json
import os
import platform
import random
import statistics
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import sessionmaker

from . import config, models  # noqa: F401  (models регистрирует таблицы)
from .db import Base, get_session
from .detector.engine import run_once
from .ingest.service import ingest_new_lines

PATHS = ["/", "/static/app.css", "/static/app.js", "/api/products", "/api/cart", "/api/orders",
         "/api/profile", "/api/search", "/api/login", "/favicon.ico"]
USER_AGENTS = [
    "Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
]
STATUSES = [(200, 880), (304, 50), (201, 20), (404, 30), (401, 12), (403, 3), (500, 5)]
RATE_PER_MIN = 150

# Запросы с LAST_HOUR получают период «последний час данных» — так по умолчанию работает обзор.
LAST_HOUR = "last_hour"
ENDPOINTS: list[tuple[str, str, dict[str, Any]]] = [
    ("Список запросов, первая страница", "/api/events", {"size": 50}),
    ("Фильтр по классу кода (4xx)", "/api/events", {"status": "4xx", "size": 50}),
    ("Фильтр по IP-адресу", "/api/events", {"src_ip": "172.28.1.10", "size": 50}),
    ("Поиск подстроки по URI, IP и User-Agent", "/api/events", {"q": "headphones", "size": 50}),
    ("Ключевые показатели", "/api/stats/summary", {}),
    ("График по минутам за всё время", "/api/stats/timeline", {"interval": 60}),
    ("Топ путей", "/api/stats/top", {"field": "path"}),
    ("Распределение кодов ответа", "/api/stats/status-codes", {}),
    ("Список инцидентов", "/api/alerts", {"status": "all"}),
    ("Показатели за последний час", "/api/stats/summary", {LAST_HOUR: True}),
    ("График за последний час", "/api/stats/timeline", {"interval": 60, LAST_HOUR: True}),
    ("Топ путей за последний час", "/api/stats/top", {"field": "path", LAST_HOUR: True}),
    ("Запросы за последний час, первая страница", "/api/events", {"size": 50, LAST_HOUR: True}),
]
START = datetime(2026, 11, 1, tzinfo=timezone.utc)


def log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def synth_log(path: str, n: int, seed: int = 1) -> None:
    """Пишет n строк в формате Zeek http.log (JSON)."""
    rnd = random.Random(seed)  # nosec B311 — синтетические данные для замера, не криптография
    start = START.timestamp()
    step = 60 / RATE_PER_MIN
    codes, weights = zip(*STATUSES)
    with open(path, "w", encoding="utf-8") as f:
        for i in range(n):
            uri = rnd.choice(PATHS)
            if uri == "/api/products":
                uri += f"?page={rnd.randint(1, 20)}" if rnd.random() < 0.5 else f"/{rnd.randint(1, 500)}"
            elif uri == "/api/search":
                uri += "?q=" + rnd.choice(["mouse", "monitor", "cable", "headphones"])
            rec = {
                "ts": round(start + i * step + rnd.random() * step, 6),
                "uid": f"B{i:017d}", "trans_depth": 1,
                "id.orig_h": f"172.28.{1 + i % 4}.{10 + rnd.randint(0, 49)}", "id.orig_p": rnd.randint(30000, 65000),
                "id.resp_h": "172.28.0.10", "id.resp_p": 80,
                "method": "POST" if uri in ("/api/login", "/api/cart") and rnd.random() < 0.7 else "GET",
                "host": "shop.lab", "uri": uri, "version": "1.1", "user_agent": rnd.choice(USER_AGENTS),
                "request_body_len": 0, "response_body_len": rnd.randint(100, 20000),
                "status_code": rnd.choices(codes, weights)[0],
            }
            f.write(json.dumps(rec) + "\n")


def _timed(fn: Callable[[], Any]) -> tuple[Any, float]:
    started = time.perf_counter()
    result = fn()
    return result, time.perf_counter() - started


def _percentile(sorted_values: list[float], q: float) -> float:
    return sorted_values[min(len(sorted_values) - 1, round(q * (len(sorted_values) - 1)))]


def measure_api(engine: Engine, repeats: int, n: int) -> list[tuple[str, float, float]]:
    """Медиана и 95-й перцентиль времени ответа, мс. Запросы идут в приложение напрямую, без сети."""
    from .api.deps import current_user
    from .main import app
    from .models import User

    factory = sessionmaker(bind=engine, expire_on_commit=False)

    def session_override():
        with factory() as session:
            yield session

    bench_user = User(id=0, login="bench", password_hash="", role="admin", is_active=True,  # nosec B106 — фиктивный пользователь замера, вход им невозможен
                      created_at=datetime.now(timezone.utc))
    app.dependency_overrides[get_session] = session_override
    app.dependency_overrides[current_user] = lambda: bench_user
    client = TestClient(app)
    data_end = START + timedelta(minutes=n / RATE_PER_MIN)
    last_hour = {"from": (data_end - timedelta(hours=1)).isoformat(), "to": data_end.isoformat()}
    results = []
    try:
        for name, url, raw_params in ENDPOINTS:
            params = {k: v for k, v in raw_params.items() if k != LAST_HOUR}
            if raw_params.get(LAST_HOUR):
                params.update(last_hour)
            for _ in range(2):  # прогрев: кэш планов и страниц PostgreSQL
                client.get(url, params=params)
            times = []
            for _ in range(repeats):
                started = time.perf_counter()
                resp = client.get(url, params=params)
                times.append((time.perf_counter() - started) * 1000)
                if resp.status_code != 200:
                    raise RuntimeError(f"{url}: HTTP {resp.status_code} {resp.text[:200]}")
            times.sort()
            results.append((name, statistics.median(times), _percentile(times, 0.95)))
    finally:
        app.dependency_overrides.clear()
    return results


def run_size(engine: Engine, n: int, repeats: int) -> dict[str, Any]:
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "http.log")
        log(f"[{n}] генерация журнала…")
        synth_log(path, n)
        size_mb = os.path.getsize(path) / 1_000_000
        log(f"[{n}] загрузка в БД…")
        with factory() as session:
            (lines, inserted), ingest_s = _timed(lambda: ingest_new_lines(session, path, "bench"))
    with engine.begin() as conn:
        conn.execute(text("ANALYZE"))
    log(f"[{n}] анализ детектором…")
    with factory() as session:
        result, detect_s = _timed(lambda: run_once(session))
    log(f"[{n}] время ответа API ({repeats} повторов)…")
    latencies = measure_api(engine, repeats, n)
    return {
        "n": n, "lines": lines, "inserted": inserted, "size_mb": size_mb,
        "ingest_s": ingest_s, "detect_s": detect_s, "findings": result.findings, "latencies": latencies,
    }


def environment(engine: Engine) -> dict[str, str]:
    cpu, mem = platform.processor() or "—", "—"
    try:
        with open("/proc/cpuinfo", encoding="utf-8") as f:
            cpu = next((line.split(":", 1)[1].strip() for line in f if line.startswith("model name")), cpu)
        with open("/proc/meminfo", encoding="utf-8") as f:
            kb = int(next(line.split()[1] for line in f if line.startswith("MemTotal")))
            mem = f"{kb / 1024 / 1024:.1f} ГБ"
    except (OSError, StopIteration, ValueError):
        pass
    with engine.connect() as conn:
        pg = conn.execute(text("SHOW server_version")).scalar()
    return {"cpu": cpu, "cores": str(os.cpu_count()), "mem": mem, "pg": str(pg), "python": platform.python_version()}


def _n(x: float, digits: int = 0) -> str:
    return f"{x:,.{digits}f}".replace(",", " ").replace(".", ",")


def render(results: list[dict[str, Any]], env: dict[str, str], repeats: int) -> str:
    out = [
        "# Замеры производительности",
        "",
        f"Дата: {datetime.now().strftime('%d.%m.%Y %H:%M')} · процессор: {env['cpu']} · ядер: {env['cores']} · "
        f"ОЗУ: {env['mem']} · PostgreSQL {env['pg']} · Python {env['python']}",
        "",
        f"Синтетический журнал Zeek http.log: 200 источников, ≈{RATE_PER_MIN} запросов в минуту, "
        "коды ответа: 200 — 88 %, 304 — 5 %, 404 — 3 %, 401/403 — 1,5 %, 500 — 0,5 %.",
        "Все компоненты (PostgreSQL, загрузчик, детектор, API) работают на одном компьютере в Docker.",
        "",
        "## Загрузка и анализ",
        "",
        "| Событий | Журнал, МБ | Загрузка, с | Загрузка, событий/с | Анализ детектором, с | Анализ, событий/с | Срабатываний |",
        "|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for r in results:
        out.append(
            f"| {_n(r['n'])} | {_n(r['size_mb'], 1)} | {_n(r['ingest_s'], 1)} | {_n(r['inserted'] / r['ingest_s'])} | "
            f"{_n(r['detect_s'], 1)} | {_n(r['n'] / r['detect_s'])} | {r['findings']} |"
        )
    out += [
        "",
        f"## Время ответа API, мс (медиана / 95-й перцентиль, {repeats} повторов)",
        "",
        "| Запрос | " + " | ".join(f"{_n(r['n'])} событий" for r in results) + " |",
        "|---|" + "---:|" * len(results),
    ]
    for i, (name, _, _) in enumerate(results[0]["latencies"]):
        cells = [f"{_n(r['latencies'][i][1], 1)} / {_n(r['latencies'][i][2], 1)}" for r in results]
        out.append(f"| {name} | " + " | ".join(cells) + " |")
    out.append("")
    return "\n".join(out)


def main() -> None:
    parser = argparse.ArgumentParser(description="Замеры производительности HTTP-монитора (результат — Markdown в stdout)")
    parser.add_argument("--sizes", type=int, nargs="+", default=[10_000, 100_000])
    parser.add_argument("--repeats", type=int, default=20)
    args = parser.parse_args()

    url = os.getenv("BENCH_DATABASE_URL") or (
        config.database_url_for(os.environ["BENCH_DATABASE_NAME"]) if os.getenv("BENCH_DATABASE_NAME") else None
    )
    if not url:
        raise SystemExit("задайте BENCH_DATABASE_NAME (например httpmon_test) — отдельную базу, которую можно очищать")
    if url == config.DATABASE_URL:
        raise SystemExit("BENCH_DATABASE_URL совпадает с рабочей базой стенда — замер её бы очистил")
    engine = create_engine(url)
    env = environment(engine)
    results = [run_size(engine, n, args.repeats) for n in args.sizes]
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    print(render(results, env, args.repeats))


if __name__ == "__main__":
    main()
