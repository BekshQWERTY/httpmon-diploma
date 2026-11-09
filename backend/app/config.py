"""Настройки приложения из переменных окружения."""
import os
import secrets

from sqlalchemy.engine import make_url


def _flag(name: str, default: str = "false") -> bool:
    return os.getenv(name, default).strip().lower() in ("1", "true", "yes", "on")


def _list(name: str, default: str = "") -> list[str]:
    return [item.strip() for item in os.getenv(name, default).split(",") if item.strip()]


DATABASE_URL = os.getenv("DATABASE_URL", "postgresql+psycopg://httpmon@localhost:15432/httpmon")


def database_url_for(name: str) -> str:
    """Адрес другой базы на том же сервере PostgreSQL (для тестов и замеров)."""
    return make_url(DATABASE_URL).set(database=name).render_as_string(hide_password=False)


# Сбор данных
ZEEK_LOG_DIR = os.getenv("ZEEK_LOG_DIR", "/zeek-logs")
SENSOR_NAME = os.getenv("SENSOR_NAME", "zeek-lab-01")
INGEST_POLL_INTERVAL = float(os.getenv("INGEST_POLL_INTERVAL", "1.0"))
# Длинные поля от атакующего (URI, User-Agent, Referrer) обрезаются, чтобы не раздувать БД
MAX_FIELD_LENGTH = int(os.getenv("MAX_FIELD_LENGTH", "8192"))
# События старше этого срока удаляет детектор; 0 — хранить всегда
RETENTION_DAYS = int(os.getenv("RETENTION_DAYS", "90"))

# API
# CORS нужен только при обращении к API с другого адреса; интерфейс и API отдаются с одного — по умолчанию выключен
CORS_ORIGINS = _list("CORS_ORIGINS")
# Swagger и схема API раскрывают устройство системы — по умолчанию выключены
ENABLE_DOCS = _flag("ENABLE_DOCS")
MAX_BODY_BYTES = int(os.getenv("MAX_BODY_BYTES", "65536"))

# Аутентификация. Если JWT_SECRET не задан, генерируется случайный ключ:
# это безопасно, но после перезапуска API все выданные токены станут недействительны.
JWT_SECRET = os.getenv("JWT_SECRET") or secrets.token_urlsafe(32)
JWT_SECRET_GENERATED = not os.getenv("JWT_SECRET")
JWT_TTL_MINUTES = int(os.getenv("JWT_TTL_MINUTES", "480"))

# Регистрация: по умолчанию новых пользователей заводит только администратор.
ALLOW_SELF_REGISTRATION = _flag("ALLOW_SELF_REGISTRATION")

# Первый администратор создаётся при старте API, если пользователей ещё нет.
ADMIN_LOGIN = os.getenv("ADMIN_LOGIN", "")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "")

# Защита входа от подбора пароля
LOGIN_MAX_FAILURES = int(os.getenv("LOGIN_MAX_FAILURES", "5"))            # на логин с одного IP
LOGIN_ACCOUNT_MAX_FAILURES = int(os.getenv("LOGIN_ACCOUNT_MAX_FAILURES", "20"))  # на логин со всех IP
LOGIN_LOCK_SECONDS = int(os.getenv("LOGIN_LOCK_SECONDS", "900"))
LOGIN_ATTEMPTS_PER_MINUTE = int(os.getenv("LOGIN_ATTEMPTS_PER_MINUTE", "20"))  # любые попытки с одного IP
REGISTRATIONS_PER_HOUR = int(os.getenv("REGISTRATIONS_PER_HOUR", "5"))  # самостоятельные, с одного IP
# Argon2 берёт ~64 МБ памяти на проверку: ограничиваем число одновременных проверок
PASSWORD_HASH_CONCURRENCY = int(os.getenv("PASSWORD_HASH_CONCURRENCY", "4"))

# Детектор аномалий
DETECTOR_INTERVAL = float(os.getenv("DETECTOR_INTERVAL", "10"))
# Срабатывания с разрывом не больше этого значения склеиваются в один инцидент
DETECTOR_MERGE_GAP = int(os.getenv("DETECTOR_MERGE_GAP", "300"))
