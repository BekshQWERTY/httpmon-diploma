"""Пароли, токены и защита входа от подбора."""
import secrets
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from . import config

JWT_ALGORITHM = "HS256"

_hasher = PasswordHasher()  # Argon2id с параметрами по умолчанию библиотеки argon2-cffi

# Хеш-заглушка: при несуществующем логине всё равно выполняется проверка пароля,
# чтобы по времени ответа нельзя было узнать, какие логины существуют.
_DUMMY_HASH = _hasher.hash(secrets.token_urlsafe(16))


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str | None, password: str) -> bool:
    try:
        return _hasher.verify(password_hash or _DUMMY_HASH, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def create_token(user_id: int, role: str) -> tuple[str, int]:
    now = datetime.now(timezone.utc)
    ttl = config.JWT_TTL_MINUTES * 60
    payload = {"sub": str(user_id), "role": role, "iat": now, "exp": now + timedelta(seconds=ttl)}
    return jwt.encode(payload, config.JWT_SECRET, algorithm=JWT_ALGORITHM), ttl


def decode_token(token: str) -> dict:
    """Проверяет подпись и срок действия; при ошибке бросает jwt.PyJWTError."""
    return jwt.decode(token, config.JWT_SECRET, algorithms=[JWT_ALGORITHM], options={"require": ["sub", "exp"]})


class LoginLimiter:
    """Временная блокировка после серии неудачных входов (ключ — логин + IP-адрес)."""

    def __init__(self) -> None:
        self._failures: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def _prune(self, key: str, now: float) -> deque[float]:
        q = self._failures[key]
        while q and now - q[0] > config.LOGIN_LOCK_SECONDS:
            q.popleft()
        return q

    def retry_after(self, key: str) -> int:
        """Сколько секунд ждать до следующей попытки; 0 — вход разрешён."""
        now = time.monotonic()
        with self._lock:
            q = self._prune(key, now)
            if len(q) < config.LOGIN_MAX_FAILURES:
                return 0
            return max(1, int(config.LOGIN_LOCK_SECONDS - (now - q[0])) + 1)

    def failure(self, key: str) -> None:
        with self._lock:
            self._prune(key, time.monotonic()).append(time.monotonic())

    def success(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)

    def clear(self) -> None:
        with self._lock:
            self._failures.clear()


login_limiter = LoginLimiter()
