"""Вход, регистрация и список пользователей."""
from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import config
from ..db import get_session
from ..models import User
from ..security import create_token, login_limiter, verify_password
from ..users import UserError, UserExists, create_user, normalize_login
from .deps import admin_user, current_user, optional_user
from .schemas import UserOut

router = APIRouter(prefix="/api/auth", tags=["Пользователи"])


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


@router.post("/login", response_model=TokenOut, summary="Вход по логину и паролю")
def login(data: LoginIn, request: Request, session: Session = Depends(get_session)) -> TokenOut:
    login_name = normalize_login(data.login)
    key = f"{login_name}|{request.client.host if request.client else '-'}"

    wait = login_limiter.retry_after(key)
    if wait:
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            f"слишком много неудачных попыток, повторите через {wait} с",
            headers={"Retry-After": str(wait)},
        )

    user = session.scalar(select(User).where(User.login == login_name))
    password_ok = verify_password(user.password_hash if user else None, data.password)
    if not (user and user.is_active and password_ok):
        login_limiter.failure(key)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "неверный логин или пароль")

    login_limiter.success(key)
    user.last_login_at = datetime.now(timezone.utc)
    session.commit()
    token, ttl = create_token(user.id, user.role)
    return TokenOut(access_token=token, expires_in=ttl, user=UserOut.model_validate(user))


@router.get("/me", response_model=UserOut, summary="Текущий пользователь")
def me(user: User = Depends(current_user)) -> UserOut:
    return UserOut.model_validate(user)


@router.post("/register", response_model=UserOut, status_code=status.HTTP_201_CREATED, summary="Регистрация пользователя")
def register(
    data: RegisterIn,
    caller: User | None = Depends(optional_user),
    session: Session = Depends(get_session),
) -> UserOut:
    """По умолчанию пользователей регистрирует администратор.

    Если включена самостоятельная регистрация (ALLOW_SELF_REGISTRATION=true),
    зарегистрироваться может любой, но только с ролью viewer.
    """
    is_admin = caller is not None and caller.role == "admin"
    if not is_admin:
        if not config.ALLOW_SELF_REGISTRATION:
            code = status.HTTP_403_FORBIDDEN if caller else status.HTTP_401_UNAUTHORIZED
            raise HTTPException(code, "регистрацию новых пользователей выполняет администратор")
        if data.role != "viewer":
            raise HTTPException(status.HTTP_403_FORBIDDEN, "роль admin назначает только администратор")
    try:
        user = create_user(session, data.login, data.password, data.role)
    except UserExists as err:
        raise HTTPException(status.HTTP_409_CONFLICT, str(err)) from None
    except UserError as err:
        raise HTTPException(422, str(err)) from None
    return UserOut.model_validate(user)


@router.get("/users", response_model=list[UserOut], summary="Список пользователей (администратор)")
def list_users(_: User = Depends(admin_user), session: Session = Depends(get_session)) -> list[UserOut]:
    return [UserOut.model_validate(u) for u in session.scalars(select(User).order_by(User.id))]


class AuthConfig(BaseModel):
    self_registration: bool


class UserUpdate(BaseModel):
    role: Literal["admin", "viewer"] | None = None
    is_active: bool | None = None


@router.get("/config", response_model=AuthConfig, summary="Настройки входа для экрана авторизации")
def auth_config() -> AuthConfig:
    return AuthConfig(self_registration=config.ALLOW_SELF_REGISTRATION)


@router.patch("/users/{user_id}", response_model=UserOut, summary="Сменить роль или отключить пользователя (администратор)")
def update_user(
    user_id: int,
    data: UserUpdate,
    admin: User = Depends(admin_user),
    session: Session = Depends(get_session),
) -> UserOut:
    user = session.get(User, user_id)
    if user is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "пользователь не найден")
    if user.id == admin.id and (data.role == "viewer" or data.is_active is False):
        raise HTTPException(status.HTTP_409_CONFLICT, "нельзя снять права администратора или отключить самого себя")
    if data.role is not None:
        user.role = data.role
    if data.is_active is not None:
        user.is_active = data.is_active
    session.flush()
    admins = session.scalar(select(func.count()).select_from(User).where(User.role == "admin", User.is_active.is_(True)))
    if not admins:
        session.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "в системе должен остаться хотя бы один активный администратор")
    session.commit()
    return UserOut.model_validate(user)
