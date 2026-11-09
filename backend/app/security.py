"""Пароли, токены и защита от подбора пароля и перегрузки."""
import secrets
import threading
import time
from collections import OrderedDict, deque
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from . import config

JWT_ALGORITHM = "HS256"

_hasher = PasswordHasher()  # Argon2id с параметрами по умолчанию argon2-cffi (64 МБ, 3 прохода)
_hash_slots = threading.BoundedSemaphore(config.PASSWORD_HASH_CONCURRENCY)


class HashingBusy(RuntimeError):
    """Все слоты проверки пароля заняты — вероятно, поток запросов на вход."""


def _with_slot(fn, *args):
    # Без ограничения сотня одновременных запросов на вход съела бы 6+ ГБ памяти.
    if not _hash_slots.acquire(timeout=10):
        raise HashingBusy("сервер занят проверкой паролей, повторите попытку")
    try:
        return fn(*args)
    finally:
        _hash_slots.release()


# Хеш-заглушка: при несуществующем логине всё равно выполняется проверка пароля,
# чтобы по времени ответа нельзя было узнать, какие логины существуют.
_DUMMY_HASH = _hasher.hash(secrets.token_urlsafe(16))


def hash_password(password: str) -> str:
    return _with_slot(_hasher.hash, password)


def verify_password(password_hash: str | None, password: str) -> bool:
    def check(h: str, p: str) -> bool:
        try:
            return _hasher.verify(h, p)
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            return False

    return _with_slot(check, password_hash or _DUMMY_HASH, password)


def create_token(user: Any) -> tuple[str, int]:
    """Токен содержит номер «поколения» (ver): после выхода или смены пароля старые токены не принимаются."""
    now = datetime.now(timezone.utc)
    ttl = config.JWT_TTL_MINUTES * 60
    payload = {
        "sub": str(user.id), "role": user.role, "ver": user.token_version or 0,
        "iat": now, "exp": now + timedelta(seconds=ttl),
    }
    return jwt.encode(payload, config.JWT_SECRET, algorithm=JWT_ALGORITHM), ttl


def decode_token(token: str) -> dict:
    """Проверяет подпись и срок действия; при ошибке бросает jwt.PyJWTError."""
    return jwt.decode(token, config.JWT_SECRET, algorithms=[JWT_ALGORITHM],
                      options={"require": ["sub", "exp", "iat"]})


class SlidingWindow:
    """Счётчик событий по ключу за скользящее окно.

    Число ключей ограничено: атакующий, перебирающий миллионы логинов, не может
    исчерпать память — самые старые ключи вытесняются.
    """

    def __init__(self, limit: int, window_seconds: int, max_keys: int = 50_000) -> None:
        self.limit, self.window, self.max_keys = limit, window_seconds, max_keys
        self._hits: OrderedDict[str, deque[float]] = OrderedDict()
        self._lock = threading.Lock()

    def _prune(self, key: str, now: float) -> deque[float]:
        q = self._hits.get(key)
        if q is None:
            q = self._hits[key] = deque()
        while q and now - q[0] > self.window:
            q.popleft()
        self._hits.move_to_end(key)
        return q

    def retry_after(self, key: str) -> int:
        """Сколько секунд ждать; 0 — лимит не исчерпан."""
        now = time.monotonic()
        with self._lock:
            q = self._prune(key, now)
            if len(q) < self.limit:
                if not q:
                    del self._hits[key]
                return 0
            return max(1, int(self.window - (now - q[0])) + 1)

    def hit(self, key: str) -> None:
        now = time.monotonic()
        with self._lock:
            self._prune(key, now).append(now)
            while len(self._hits) > self.max_keys:
                self._hits.popitem(last=False)

    def reset(self, key: str) -> None:
        with self._lock:
            self._hits.pop(key, None)

    def clear(self) -> None:
        with self._lock:
            self._hits.clear()


class Limits:
    """Все ограничители частоты API. Пересоздаются при смене настроек (в тестах)."""

    def __init__(self) -> None:
        self.failures_ip = SlidingWindow(config.LOGIN_MAX_FAILURES, config.LOGIN_LOCK_SECONDS)
        self.failures_account = SlidingWindow(config.LOGIN_ACCOUNT_MAX_FAILURES, config.LOGIN_LOCK_SECONDS)
        self.attempts_ip = SlidingWindow(config.LOGIN_ATTEMPTS_PER_MINUTE, 60)
        self.registrations_ip = SlidingWindow(config.REGISTRATIONS_PER_HOUR, 3600)

    def clear(self) -> None:
        for limiter in (self.failures_ip, self.failures_account, self.attempts_ip, self.registrations_ip):
            limiter.clear()


limits = Limits()
