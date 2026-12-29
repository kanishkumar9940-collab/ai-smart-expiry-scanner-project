import json
import logging
import time
from urllib.parse import urlsplit
from uuid import uuid4

from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware


def _origin_for_log(value: str | None) -> str | None:
    if value is None:
        return None
    if len(value) > 512 or any(not char.isprintable() for char in value):
        return "<invalid-origin>"
    try:
        parts = urlsplit(value)
        hostname = parts.hostname
        port = parts.port
    except ValueError:
        return "<invalid-origin>"
    if not parts.scheme or not hostname or parts.username or parts.password:
        return "<invalid-origin>"
    host = f"[{hostname}]" if ":" in hostname else hostname
    if port is not None:
        host = f"{host}:{port}"
    return _header_for_log(f"{parts.scheme}://{host}")


def _header_for_log(value: str | None) -> str | None:
    if value is None:
        return None
    return "".join(char if char.isprintable() else "?" for char in value[:512])


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "timestamp": self.formatTime(record, "%Y-%m-%dT%H:%M:%S"),
            "level": record.levelname,
            "message": record.getMessage(),
        }
        for key in (
            "request_id",
            "method",
            "path",
            "status_code",
            "duration_ms",
            "auth_event",
            "auth_reason",
            "origin",
            "referer",
            "host",
            "rejection_reason",
        ):
            if hasattr(record, key):
                payload[key] = getattr(record, key)
        return json.dumps(payload)


def log_auth_event(
    request: Request,
    event: str,
    *,
    status_code: int,
    reason: str | None = None,
) -> None:
    extra = {
        "request_id": getattr(request.state, "request_id", None),
        "method": request.method,
        "path": request.url.path,
        "status_code": status_code,
        "auth_event": event,
    }
    if reason is not None:
        extra["auth_reason"] = reason
    level = logging.WARNING if status_code >= 400 else logging.INFO
    logging.getLogger("app.auth").log(level, event, extra=extra)


def log_origin_rejection(request: Request, reason: str) -> None:
    logging.getLogger("app.security").warning(
        "request_origin_rejected",
        extra={
            "request_id": getattr(request.state, "request_id", None),
            "method": request.method,
            "path": request.url.path,
            "status_code": 403,
            "auth_event": "request_origin_rejected",
            "origin": _origin_for_log(request.headers.get("origin")),
            "referer": _origin_for_log(request.headers.get("referer")),
            "host": _header_for_log(request.headers.get("host")),
            "rejection_reason": reason,
        },
    )


def configure_logging() -> None:
    handler = logging.StreamHandler()
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(logging.INFO)


class RequestLoggingMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        request_id = request.headers.get("X-Request-ID", str(uuid4()))
        request.state.request_id = request_id
        started = time.perf_counter()
        response = await call_next(request)
        duration_ms = round((time.perf_counter() - started) * 1000, 2)
        response.headers["X-Request-ID"] = request_id
        logging.getLogger("app.request").info(
            "request_complete",
            extra={
                "request_id": request_id,
                "method": request.method,
                "path": request.url.path,
                "status_code": response.status_code,
                "duration_ms": duration_ms,
            },
        )
        return response

