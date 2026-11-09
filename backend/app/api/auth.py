"""Вход, выход, регистрация, смена пароля и управление пользователями.

Защита входа (уровни срабатывают независимо):
* не больше LOGIN_ATTEMPTS_PER_MINUTE любых попыток с одного IP в минуту;
* не больше LOGIN_MAX_FAILURES неудач для пары «логин + IP» за LOGIN_LOCK_SECONDS;
* не больше LOGIN_ACCOUNT_MAX_FAILURES неудач для логина со всех адресов (распределённый подбор);
* одновременно выполняется не больше PASSWORD_HASH_CONCURRENCY проверок Argon2.
Все события входа пишутся в журнал «security».
"""
import logging
from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import config
from ..db import get_session
from ..models import User
from ..security import HashingBusy, create_token, limits, verify_password
from ..users import UserError, UserExists, create_user, normalize_login, set_password
from .deps import admin_user, client_ip, current_user, optional_user
from .schemas import UserOut

router = APIRouter(prefix="/api/auth", tags=["Пользователи"])
audit = logging.getLogger("security")


class LoginIn(BaseModel):
    login: str = Field(max_length=64)
    password: str = Field(max_length=128)


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserOut


class RegisterIn(BaseModel):
    login: str = Field(max_length=64)
    password: str = Field(max_length=128)
    role: Literal["admin", "viewer"] = "viewer"


class PasswordIn(BaseModel):
    current_password: str = Field(max_length=128)
    new_password: str = Field(max_length=128)


class AuthConfig(BaseModel):
    self_registration: bool


class UserUpdate(BaseModel):
    role: Literal["admin", "viewer"] | None = None
    is_active: bool | None = None
    password: str | None = Field(None, max_length=128, description="новый пароль (сброс администратором)")


def _too_many(wait: int) -> HTTPException:
    return HTTPException(status.HTTP_429_TOO_MANY_REQUESTS,
                         f"слишком много попыток, повторите через {wait} с", headers={"Retry-After": str(wait)})


def _busy() -> HTTPException:
    return HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "сервер занят, повторите попытку", headers={"Retry-After": "5"})


def _token_out(user: User) -> TokenOut:
    token, ttl = create_token(user)
    return TokenOut(access_token=token, expires_in=ttl, user=UserOut.model_validate(user))


@router.post("/login", response_model=TokenOut, summary="Вход по логину и паролю")
def login(data: LoginIn, request: Request, session: Session = Depends(get_session)) -> TokenOut:
    ip = client_ip(request)
    name = normalize_login(data.login)
    pair = f"{name}|{ip}"

    wait = max(limits.attempts_ip.retry_after(ip), limits.failures_ip.retry_after(pair),
               limits.failures_account.retry_after(name))
    if wait:
        audit.warning("вход заблокирован: логин=%r ip=%s ждать=%dс", name, ip, wait)
        raise _too_many(wait)
    limits.attempts_ip.hit(ip)

    user = session.scalar(select(User).where(User.login == name))
    try:
        password_ok = verify_password(user.password_hash if user else None, data.password)
    except HashingBusy:
        audit.warning("вход отклонён: перегрузка проверки паролей, ip=%s", ip)
        raise _busy() from None
    if not (user and user.is_active and password_ok):
        limits.failures_ip.hit(pair)
        limits.failures_account.hit(name)
        audit.warning("неудачный вход: логин=%r ip=%s", name, ip)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "неверный логин или пароль")

    limits.failures_ip.reset(pair)
    user.last_login_at = datetime.now(timezone.utc)
    session.commit()
    audit.info("вход: логин=%r ip=%s", name, ip)
    return _token_out(user)


@router.post("/logout", status_code=204, summary="Выход: отзыв всех токенов пользователя")
def logout(request: Request, user: User = Depends(current_user), session: Session = Depends(get_session)) -> Response:
    user.token_version = (user.token_version or 0) + 1
    session.commit()
    audit.info("выход: логин=%r ip=%s", user.login, client_ip(request))
    return Response(status_code=204)


@router.get("/me", response_model=UserOut, summary="Текущий пользователь")
def me(user: User = Depends(current_user)) -> UserOut:
    return UserOut.model_validate(user)


@router.post("/password", response_model=TokenOut, summary="Сменить свой пароль")
def change_password(data: PasswordIn, request: Request, user: User = Depends(current_user),
                    session: Session = Depends(get_session)) -> TokenOut:
    """После смены все прежние токены (и на других устройствах) перестают действовать; возвращается новый."""
    ip = client_ip(request)
    pair = f"{user.login}|{ip}"
    wait = limits.failures_ip.retry_after(pair)
    if wait:
        raise _too_many(wait)
    try:
        ok = verify_password(user.password_hash, data.current_password)
        if not ok:
            limits.failures_ip.hit(pair)
            audit.warning("смена пароля: неверный текущий пароль, логин=%r ip=%s", user.login, ip)
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "текущий пароль указан неверно")
        set_password(session, user, data.new_password)
    except HashingBusy:
        raise _busy() from None
    except UserError as err:
        raise HTTPException(422, str(err)) from None
    audit.info("пароль изменён: логин=%r ip=%s", user.login, ip)
    return _token_out(user)


@router.post("/register", response_model=UserOut, status_code=status.HTTP_201_CREATED, summary="Регистрация пользователя")
def register(
    data: RegisterIn,
    request: Request,
    caller: User | None = Depends(optional_user),
    session: Session = Depends(get_session),
) -> UserOut:
    """По умолчанию пользователей регистрирует администратор.

    Если включена самостоятельная регистрация (ALLOW_SELF_REGISTRATION=true),
    зарегистрироваться может любой, но только с ролью viewer и не чаще REGISTRATIONS_PER_HOUR в час с одного IP.
    """
    ip = client_ip(request)
    is_admin = caller is not None and caller.role == "admin"
    if not is_admin:
        if not config.ALLOW_SELF_REGISTRATION:
            code = status.HTTP_403_FORBIDDEN if caller else status.HTTP_401_UNAUTHORIZED
            raise HTTPException(code, "регистрацию новых пользователей выполняет администратор")
        if data.role != "viewer":
            raise HTTPException(status.HTTP_403_FORBIDDEN, "роль admin назначает только администратор")
        wait = limits.registrations_ip.retry_after(ip)
        if wait:
            raise _too_many(wait)
        limits.registrations_ip.hit(ip)
    try:
        user = create_user(session, data.login, data.password, data.role)
    except UserExists as err:
        raise HTTPException(status.HTTP_409_CONFLICT, str(err)) from None
    except UserError as err:
        raise HTTPException(422, str(err)) from None
    except HashingBusy:
        raise _busy() from None
    audit.info("регистрация: логин=%r роль=%s кем=%s ip=%s", user.login, user.role,
               caller.login if caller else "самостоятельно", ip)
    return UserOut.model_validate(user)


@router.get("/users", response_model=list[UserOut], summary="Список пользователей (администратор)")
def list_users(_: User = Depends(admin_user), session: Session = Depends(get_session)) -> list[UserOut]:
    return [UserOut.model_validate(u) for u in session.scalars(select(User).order_by(User.id))]


@router.get("/config", response_model=AuthConfig, summary="Настройки входа для экрана авторизации")
def auth_config() -> AuthConfig:
    return AuthConfig(self_registration=config.ALLOW_SELF_REGISTRATION)


@router.patch("/users/{user_id}", response_model=UserOut, summary="Роль, отключение или сброс пароля (администратор)")
def update_user(
    user_id: int,
    data: UserUpdate,
    request: Request,
    admin: User = Depends(admin_user),
    session: Session = Depends(get_session),
) -> UserOut:
    user = session.get(User, user_id)
    if user is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "пользователь не найден")
    if user.id == admin.id and (data.role == "viewer" or data.is_active is False):
        raise HTTPException(status.HTTP_409_CONFLICT, "нельзя снять права администратора или отключить самого себя")

    changes = []
    if data.role is not None and data.role != user.role:
        user.role = data.role
        changes.append(f"роль={data.role}")
    if data.is_active is not None and data.is_active != user.is_active:
        user.is_active = data.is_active
        changes.append(f"активен={data.is_active}")
    if changes:
        user.token_version = (user.token_version or 0) + 1  # старые токены с прежними правами не действуют
    session.flush()
    admins = session.scalar(select(func.count()).select_from(User).where(User.role == "admin", User.is_active.is_(True)))
    if not admins:
        session.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "в системе должен остаться хотя бы один активный администратор")

    if data.password is not None:
        try:
            set_password(session, user, data.password)  # фиксирует и остальные изменения
        except UserError as err:
            session.rollback()
            raise HTTPException(422, str(err)) from None
        except HashingBusy:
            session.rollback()
            raise _busy() from None
        changes.append("пароль сброшен")
    else:
        session.commit()
    if changes:
        audit.info("пользователь %r изменён (%s) администратором %r ip=%s",
                   user.login, ", ".join(changes), admin.login, client_ip(request))
    return UserOut.model_validate(user)
