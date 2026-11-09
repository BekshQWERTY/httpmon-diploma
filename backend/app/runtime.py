"""Общий цикл фоновых сервисов (загрузчик, детектор).

* Сбой не останавливает сервис: при недоступной базе или неожиданной ошибке
  проход повторяется с растущей паузой 1 → 2 → 4 → 8 → 10 с, затем работа продолжается.
* После каждого успешного прохода обновляется файл-«пульс» HEARTBEAT_FILE.
  Проверка здоровья Docker считает сервис неисправным, если пульс старше 60 с —
  то есть когда сервис завис или не может работать дольше минуты.
"""
import logging
import os
import time
from collections.abc import Callable

from sqlalchemy.exc import InterfaceError, OperationalError

HEARTBEAT_FILE = os.getenv("HEARTBEAT_FILE", "/tmp/heartbeat")
MAX_BACKOFF = 10.0  # попытка подключиться к БД дешёвая — после сбоя сервис возвращается не позже чем через 10 с


def heartbeat() -> None:
    try:
        with open(HEARTBEAT_FILE, "w", encoding="utf-8") as f:
            f.write(str(time.time()))
    except OSError:
        pass


def _short(err: Exception) -> str:
    orig = getattr(err, "orig", None) or err
    return str(orig).strip().splitlines()[0][:160] if str(orig).strip() else type(orig).__name__


def run_forever(step: Callable[[], None], interval: float, log: logging.Logger, name: str) -> None:
    delay = 1.0
    failing = False
    while True:
        try:
            step()
        except (OperationalError, InterfaceError) as err:
            log.warning("%s: база данных недоступна (%s), повтор через %.0f с", name, _short(err), delay)
        except Exception:  # noqa: BLE001 — сервис мониторинга не должен останавливаться из-за одной ошибки
            log.exception("%s: ошибка прохода, повтор через %.0f с", name, delay)
        else:
            if failing:
                log.info("%s: работа восстановлена", name)
            failing, delay = False, 1.0
            heartbeat()
            time.sleep(interval)
            continue
        failing = True
        time.sleep(delay)
        delay = min(delay * 2, MAX_BACKOFF)
