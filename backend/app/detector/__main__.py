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
from ..runtime import run_forever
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

    def check() -> None:
        with SessionLocal() as session:
            result = run_once(session)
        if result.new_events or result.findings or result.rule_errors:
            log.info("новых событий: %d · срабатываний: %d · новых инцидентов: %d · обновлено: %d%s",
                     result.new_events, result.findings, result.created, result.updated,
                     f" · правила с ошибкой: {', '.join(result.rule_errors)}" if result.rule_errors else "")

    if not args.follow:
        check()
        return

    next_purge = {"at": 0.0}

    def step() -> None:
        if config.RETENTION_DAYS > 0 and time.monotonic() >= next_purge["at"]:
            with SessionLocal() as session:
                removed = purge_old_events(session, config.RETENTION_DAYS)
            if removed:
                log.info("удалено событий старше %d дн.: %d", config.RETENTION_DAYS, removed)
            next_purge["at"] = time.monotonic() + 3600
        check()

    run_forever(step, config.DETECTOR_INTERVAL, log, "детектор")


if __name__ == "__main__":
    main()
