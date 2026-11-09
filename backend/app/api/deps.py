"""Зависимости FastAPI: текущий пользователь, проверка роли, адрес клиента."""
import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from ..db import get_session
from ..models import User
from ..security import decode_token

bearer = HTTPBearer(auto_error=False, description="JWT из POST /api/auth/login")

_UNAUTHORIZED = {"WWW-Authenticate": "Bearer"}


def client_ip(request: Request) -> str:
    """Адрес клиента. За прокси (Caddy) uvicorn подставляет его из X-Forwarded-For,
    но только если запрос пришёл от доверенного адреса прокси (--forwarded-allow-ips)."""
    return request.client.host if request.client else "-"


def optional_user(
    creds: HTTPAuthorizationCredentials | None = Depends(bearer),
    session: Session = Depends(get_session),
) -> User | None:
    if creds is None:
        return None
    try:
        payload = decode_token(creds.credentials)
        user_id = int(payload["sub"])
        version = int(payload.get("ver", -1))
    except (jwt.PyJWTError, KeyError, ValueError, TypeError):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "недействительный или просроченный токен", _UNAUTHORIZED)
    user = session.get(User, user_id)
    if user is None or not user.is_active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "пользователь не найден или отключён", _UNAUTHORIZED)
    if version != (user.token_version or 0):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "сеанс завершён, войдите снова", _UNAUTHORIZED)
    return user


def current_user(user: User | None = Depends(optional_user)) -> User:
    if user is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "требуется вход в систему", _UNAUTHORIZED)
    return user


def admin_user(user: User = Depends(current_user)) -> User:
    if user.role != "admin":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "нужны права администратора")
    return user
