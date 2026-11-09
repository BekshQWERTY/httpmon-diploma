"""Настройки приложения из переменных окружения."""
import os
import secrets


def _flag(name: str, default: str = "false") -> bool:
    return os.getenv(name, default).strip().lower() in ("1", "true", "yes", "on")


def _list(name: str, default: str) -> list[str]:
    return [item.strip() for item in os.getenv(name, default).split(",") if item.strip()]


DATABASE_URL = os.getenv("DATABASE_URL", "postgresql+psycopg://httpmon:httpmon@localhost:15432/httpmon")

# Сбор данных
ZEEK_LOG_DIR = os.getenv("ZEEK_LOG_DIR", "/zeek-logs")
SENSOR_NAME = os.getenv("SENSOR_NAME", "zeek-lab-01")
INGEST_POLL_INTERVAL = float(os.getenv("INGEST_POLL_INTERVAL", "1.0"))

# API
CORS_ORIGINS = _list("CORS_ORIGINS", "http://localhost:5173")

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
LOGIN_MAX_FAILURES = int(os.getenv("LOGIN_MAX_FAILURES", "5"))
LOGIN_LOCK_SECONDS = int(os.getenv("LOGIN_LOCK_SECONDS", "900"))

# Детектор аномалий
DETECTOR_INTERVAL = float(os.getenv("DETECTOR_INTERVAL", "10"))
# Срабатывания с разрывом не больше этого значения склеиваются в один инцидент
DETECTOR_MERGE_GAP = int(os.getenv("DETECTOR_MERGE_GAP", "300"))
