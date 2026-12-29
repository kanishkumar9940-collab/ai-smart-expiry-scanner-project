import hmac

from fastapi import Request

from app.core.config import settings
from app.core.errors import AppError
from app.core.logging import log_origin_rejection


def require_same_origin(request: Request) -> None:
    origin = request.headers.get("origin")
    if origin not in settings.allowed_cors_origins:
        log_origin_rejection(
            request,
            "origin_missing" if origin is None else "origin_not_allowlisted",
        )
        raise AppError("CSRF_FAILED", "Request origin is not allowed", 403)


def require_csrf(request: Request) -> None:
    require_same_origin(request)
    cookie_token = request.cookies.get(settings.csrf_cookie_name)
    header_token = request.headers.get("X-CSRF-Token")
    if (
        not cookie_token
        or not header_token
        or not hmac.compare_digest(cookie_token, header_token)
    ):
        raise AppError("CSRF_FAILED", "CSRF token is missing or invalid", 403)
