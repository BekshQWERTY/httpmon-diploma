"""Загрузчик журналов Zeek.

    python -m app.ingest --follow                      # онлайн: следить за $ZEEK_LOG_DIR/http.log
    python -m app.ingest --file path/http.log          # офлайн: разовая загрузка файла
    python -m app.ingest --file ... --sensor pcap:x --replace   # перезагрузить эксперимент начисто
"""
import argparse
import logging
import os

from sqlalchemy import delete

from .. import config
from ..db import SessionLocal, engine, init_db, wait_for_db
from ..models import HttpEvent, IngestState
from ..runtime import run_forever
from .service import ingest_new_lines

log = logging.getLogger("ingest")


def main() -> None:
    parser = argparse.ArgumentParser(description="Загрузка журнала Zeek http.log в базу данных")
    parser.add_argument("--file", help="путь к http.log (по умолчанию $ZEEK_LOG_DIR/http.log)")
    parser.add_argument("--follow", action="store_true", help="не завершаться и дочитывать новые строки")
    parser.add_argument("--sensor", default=config.SENSOR_NAME, help="имя источника данных в записях")
    parser.add_argument("--replace", action="store_true", help="удалить ранее загруженные события этого источника")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

    path = os.path.abspath(args.file or os.path.join(config.ZEEK_LOG_DIR, "http.log"))
    wait_for_db(engine)
    init_db(engine)
    log.info("файл: %s · источник: %s · режим: %s", path, args.sensor, "слежение" if args.follow else "разовая загрузка")

    if args.replace:
        with SessionLocal() as session:
            removed = session.execute(delete(HttpEvent).where(HttpEvent.sensor == args.sensor)).rowcount
            session.execute(delete(IngestState).where(IngestState.path == path))
            session.commit()
        log.info("удалено прежних событий источника %s: %d", args.sensor, removed)

    if not args.follow:
        if not os.path.exists(path):
            log.error("файл не найден: %s", path)
            raise SystemExit(1)
        with SessionLocal() as session:
            lines, inserted = ingest_new_lines(session, path, args.sensor)
        log.info("прочитано строк: %d, добавлено событий: %d", lines, inserted)
        return

    waiting = {"announced": False}

    def step() -> None:
        # Файла может не быть (ещё не было запросов или Zeek перезапускается) — ingest_new_lines
        # в этом случае дочитает переименованный файл, если он есть, или ничего не сделает.
        if not os.path.exists(path) and not waiting["announced"]:
            log.info("ожидание файла %s (появится после первого HTTP-запроса)", path)
            waiting["announced"] = True
        with SessionLocal() as session:
            lines, inserted = ingest_new_lines(session, path, args.sensor)
        if lines:
            waiting["announced"] = False
            log.info("прочитано строк: %d, добавлено событий: %d", lines, inserted)

    run_forever(step, config.INGEST_POLL_INTERVAL, log, "загрузчик")


if __name__ == "__main__":
    main()
