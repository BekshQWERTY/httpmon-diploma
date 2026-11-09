"""Работа с пользователями: создание, первый администратор, консольная команда.

    python -m app.users create admin --role admin     # пароль запрашивается интерактивно
"""
import argparse
import getpass
import logging
import re
from datetime import datetime, timezone

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from . import config
from .models import User
from .security import hash_password

log = logging.getLogger("users")

LOGIN_RE = re.compile(r"^[a-z0-9._-]{3,64}$")
PASSWORD_MIN, PASSWORD_MAX = 10, 128
ROLES = ("admin", "viewer")


class UserError(ValueError):
    """Ошибка проверки данных пользователя (сообщение показывается пользователю)."""


class UserExists(UserError):
    pass


def normalize_login(login: str) -> str:
    return login.strip().lower()


# Самые частые пароли из утечек (в том числе длиной от 10 символов) и их основы
COMMON_PASSWORDS = {
    "1234567890", "0987654321", "12345678910", "123456789a", "1q2w3e4r5t", "1qaz2wsx3edc",
    "qwertyuiop", "qwerty12345", "qwerty123456", "asdfghjkl1", "zxcvbnm123", "password12",
    "password123", "password1234", "passw0rd123", "iloveyou12", "administrator", "admin12345",
    "adminadmin", "welcome123", "letmein123", "changeme123", "1111111111", "0000000000",
    "abc1234567", "abcdefghij", "qazwsxedcr", "monkey12345", "dragon12345", "superman123",
    "йцукенгшщз", "пароль1234", "парольпароль",
}


def validate_password(password: str, login: str) -> None:
    if not PASSWORD_MIN <= len(password) <= PASSWORD_MAX:
        raise UserError(f"пароль: от {PASSWORD_MIN} до {PASSWORD_MAX} символов")
    lowered = password.lower()
    if login and login in lowered:
        raise UserError("пароль не должен содержать логин")
    if lowered in COMMON_PASSWORDS or len(set(lowered)) < 4:
        raise UserError("пароль слишком простой: он есть в списках популярных паролей или почти из одного символа")


def validate_new_user(login: str, password: str, role: str) -> str:
    login = normalize_login(login)
    if not LOGIN_RE.fullmatch(login):
        raise UserError("логин: 3–64 символа, латинские буквы, цифры, точка, дефис, подчёркивание")
    validate_password(password, login)
    if role not in ROLES:
        raise UserError("роль: admin или viewer")
    return login


def set_password(session: Session, user: User, password: str) -> None:
    """Меняет пароль и отзывает все ранее выданные токены пользователя."""
    validate_password(password, user.login)
    user.password_hash = hash_password(password)
    user.token_version = (user.token_version or 0) + 1
    session.commit()


def create_user(session: Session, login: str, password: str, role: str = "viewer") -> User:
    login = validate_new_user(login, password, role)
    user = User(
        login=login,
        password_hash=hash_password(password),
        role=role,
        is_active=True,
        created_at=datetime.now(timezone.utc),
        token_version=0,
    )
    session.add(user)
    try:
        session.commit()
    except IntegrityError:
        session.rollback()
        raise UserExists("пользователь с таким логином уже существует") from None
    return user


def ensure_initial_admin(session: Session) -> None:
    """Создаёт администратора из ADMIN_LOGIN/ADMIN_PASSWORD, если в системе ещё нет пользователей."""
    if session.scalar(select(func.count()).select_from(User)):
        return
    if not (config.ADMIN_LOGIN and config.ADMIN_PASSWORD):
        log.warning("пользователей нет: задайте ADMIN_LOGIN и ADMIN_PASSWORD или выполните «python -m app.users create»")
        return
    try:
        create_user(session, config.ADMIN_LOGIN, config.ADMIN_PASSWORD, "admin")
        log.info("создан администратор %s", normalize_login(config.ADMIN_LOGIN))
    except UserExists:
        pass  # параллельный старт уже создал его
    except UserError as err:
        log.error("первый администратор не создан: %s", err)


def main() -> None:
    from .db import SessionLocal, engine, init_db, wait_for_db

    parser = argparse.ArgumentParser(description="Управление пользователями HTTP-монитора")
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser("create", help="создать пользователя")
    create.add_argument("login")
    create.add_argument("--role", choices=ROLES, default="viewer")
    args = parser.parse_args()

    wait_for_db(engine)
    init_db(engine)
    password = getpass.getpass("Пароль: ")
    if password != getpass.getpass("Повторите пароль: "):
        raise SystemExit("пароли не совпадают")
    with SessionLocal() as session:
        try:
            user = create_user(session, args.login, password, args.role)
        except UserError as err:
            raise SystemExit(f"ошибка: {err}") from None
    print(f"создан пользователь {user.login} ({user.role})")


if __name__ == "__main__":
    main()
