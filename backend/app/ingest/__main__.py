"""Загрузчик журналов Zeek.

    python -m app.ingest --follow                      # онлайн: следить за $ZEEK_LOG_DIR/http.log
    python -m app.ingest --file path/http.log          # офлайн: разовая загрузка файла
    python -m app.ingest --file ... --sensor pcap:x --replace   # перезагрузить эксперимент начисто
"""
import argparse
import logging
import os
import time

from sqlalchemy import delete

from .. import config
from ..db import SessionLocal, engine, init_db, wait_for_db
from ..models import HttpEvent, IngestState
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

    announced_wait = False
    while True:
        if not os.path.exists(path):
            if not args.follow:
                log.error("файл не найден: %s", path)
                raise SystemExit(1)
            if not announced_wait:
                log.info("ожидание файла %s (появится после первого HTTP-запроса)", path)
                announced_wait = True
        else:
            announced_wait = False
            with SessionLocal() as session:
                lines, inserted = ingest_new_lines(session, path, args.sensor)
            if lines:
                log.info("прочитано строк: %d, добавлено событий: %d", lines, inserted)
            elif not args.follow:
                log.info("новых строк нет")
        if not args.follow:
            break
        time.sleep(config.INGEST_POLL_INTERVAL)


if __name__ == "__main__":
    main()
