from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jwt import InvalidTokenError
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.csrf import require_csrf
from app.core.database import get_db
from app.core.errors import AppError
from app.core.logging import log_auth_event
from app.core.security import decode_access_token_claims
from app.repositories.revoked_token_repo import RevokedTokenRepository
from app.repositories.user_repo import UserRepository

bearer = HTTPBearer(auto_error=False)


def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
    db: Session = Depends(get_db),
):
    token = (
        credentials.credentials
        if credentials is not None
        else request.cookies.get(settings.auth_cookie_name)
    )
    if token is None:
        log_auth_event(
            request,
            "authentication_failed",
            status_code=401,
            reason="missing_token",
        )
        raise AppError("UNAUTHORIZED", "Authentication required", 401)
    if credentials is None and request.method not in {"GET", "HEAD", "OPTIONS"}:
        try:
            require_csrf(request)
        except AppError as exc:
            log_auth_event(
                request,
                "authentication_csrf_failed",
                status_code=exc.status_code,
                reason=exc.code.lower(),
            )
            raise
    try:
        claims = decode_access_token_claims(token)
    except (InvalidTokenError, ValueError, KeyError) as exc:
        log_auth_event(
            request,
            "authentication_failed",
            status_code=401,
            reason="invalid_or_expired_token",
        )
        raise AppError("UNAUTHORIZED", "Invalid or expired token", 401) from exc
    if claims.token_id and RevokedTokenRepository(db).contains(claims.token_id):
        log_auth_event(
            request,
            "authentication_failed",
            status_code=401,
            reason="revoked_token",
        )
        raise AppError("UNAUTHORIZED", "Invalid or expired token", 401)
    user = UserRepository(db).get_by_id(claims.user_id)
    if user is None:
        log_auth_event(
            request,
            "authentication_failed",
            status_code=401,
            reason="user_not_found",
        )
        raise AppError("UNAUTHORIZED", "Invalid or expired token", 401)
    return user

