"""Запуск детектора аномалий.

    python -m app.detector --follow          # постоянная работа (сервис detector в docker compose)
    python -m app.detector                   # один проход, например после импорта pcap
    python -m app.detector --rebuild --yes   # удалить инциденты и пересчитать всё заново
"""
import argparse
import logging
import time

from .. import config
from ..db import SessionLocal, engine, init_db, wait_for_db
from .engine import purge_old_events, rebuild, run_once

log = logging.getLogger("detector")


def main() -> None:
    parser = argparse.ArgumentParser(description="Детектор аномалий HTTP-трафика")
    parser.add_argument("--follow", action="store_true", help=f"проверять новые события каждые {config.DETECTOR_INTERVAL:g} с")
    parser.add_argument("--rebuild", action="store_true", help="удалить все инциденты и проанализировать события заново")
    parser.add_argument("--yes", action="store_true", help="не спрашивать подтверждение для --rebuild")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

    wait_for_db(engine)
    init_db(engine)

    if args.rebuild:
        if not args.yes and input("Удалить все инциденты и их журнал? [y/N] ").strip().lower() != "y":
            raise SystemExit("отменено")
        with SessionLocal() as session:
            rebuild(session)
        log.info("инциденты удалены, анализ начнётся с первого события")

    log.info("детектор запущен (%s)", "постоянная работа" if args.follow else "один проход")
    next_purge = 0.0
    while True:
        if args.follow and time.monotonic() >= next_purge and config.RETENTION_DAYS > 0:
            with SessionLocal() as session:
                removed = purge_old_events(session, config.RETENTION_DAYS)
            if removed:
                log.info("удалено событий старше %d дн.: %d", config.RETENTION_DAYS, removed)
            next_purge = time.monotonic() + 3600
        with SessionLocal() as session:
            result = run_once(session)
        if result.new_events or result.findings:
            log.info("новых событий: %d · срабатываний: %d · новых инцидентов: %d · обновлено: %d",
                     result.new_events, result.findings, result.created, result.updated)
        if not args.follow:
            break
        time.sleep(config.DETECTOR_INTERVAL)


if __name__ == "__main__":
    main()
