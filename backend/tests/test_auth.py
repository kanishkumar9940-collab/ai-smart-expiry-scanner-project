import logging
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import jwt
from fastapi.testclient import TestClient

from app.core.config import settings
from app.core.logging import JsonFormatter, _header_for_log, _origin_for_log
from app.core.security import create_access_token
from app.main import create_app


def _origin_headers(
    csrf_token: str | None = None,
    origin: str | None = None,
) -> dict[str, str]:
    headers = {"Origin": origin or settings.cors_origin}
    if csrf_token:
        headers["X-CSRF-Token"] = csrf_token
    return headers


def _preauth_headers(
    client: TestClient,
    origin: str | None = None,
) -> dict[str, str]:
    origin = origin or settings.cors_origin
    response = client.get(
        "/api/v1/auth/csrf",
        headers={"Origin": origin},
    )
    assert response.status_code == 200
    return _origin_headers(response.json()["csrf_token"], origin)


def test_register_and_login_issue_http_only_cookie_without_exposing_jwt(client):
    registration = client.post(
        "/api/v1/auth/register",
        headers=_preauth_headers(client),
        json={"email": "person@example.com", "password": "password123"},
    )

    assert registration.status_code == 200
    register_body = registration.json()
    assert "access_token" not in register_body
    assert register_body["user"]["email"] == "person@example.com"
    assert register_body["csrf_token"]
    auth_cookie = next(
        cookie
        for cookie in registration.headers.get_list("set-cookie")
        if cookie.startswith(f"{settings.auth_cookie_name}=")
    )
    assert "httponly" in auth_cookie.lower()
    assert "path=/api/v1" in auth_cookie.lower()
    assert "samesite=lax" in auth_cookie.lower()
    assert registration.headers["cache-control"] == "no-store"

    session = client.get("/api/v1/auth/session")
    assert session.status_code == 200
    assert session.json()["user"] == register_body["user"]
    assert session.json()["csrf_token"] == register_body["csrf_token"]
    assert client.get("/api/v1/dashboard/summary").status_code == 200

    login = client.post(
        "/api/v1/auth/login",
        headers=_origin_headers(register_body["csrf_token"]),
        json={"email": "person@example.com", "password": "password123"},
    )
    assert login.status_code == 200
    assert "access_token" not in login.json()
    assert login.json()["user"] == register_body["user"]
    assert any(
        cookie.startswith(f"{settings.auth_cookie_name}=")
        and "httponly" in cookie.lower()
        for cookie in login.headers.get_list("set-cookie")
    )


def test_login_cookie_authenticates_dashboard_request(client):
    registration = client.post(
        "/api/v1/auth/register",
        headers=_preauth_headers(client),
        json={"email": "login-dashboard@example.com", "password": "password123"},
    )
    assert registration.status_code == 200
    client.cookies.clear()

    login = client.post(
        "/api/v1/auth/login",
        headers=_preauth_headers(client),
        json={"email": "login-dashboard@example.com", "password": "password123"},
    )

    assert login.status_code == 200
    assert login.json()["csrf_token"]
    assert "access_token" not in login.json()
    auth_cookie = next(
        cookie
        for cookie in login.headers.get_list("set-cookie")
        if cookie.startswith(f"{settings.auth_cookie_name}=")
    )
    assert "httponly" in auth_cookie.lower()
    assert "path=/api/v1" in auth_cookie.lower()
    assert client.cookies.get(settings.auth_cookie_name)
    dashboard = client.get("/api/v1/dashboard/summary")
    assert dashboard.status_code == 200


def test_login_diagnostics_are_structured_without_credentials(client, caplog):
    registration = client.post(
        "/api/v1/auth/register",
        headers=_preauth_headers(client),
        json={"email": "safe-log@example.com", "password": "password123"},
    )
    assert registration.status_code == 200
    client.cookies.clear()
    preauth_headers = _preauth_headers(client)

    with caplog.at_level(logging.INFO, logger="app.auth"):
        login = client.post(
            "/api/v1/auth/login",
            headers=preauth_headers,
            json={"email": "safe-log@example.com", "password": "password123"},
        )
        failed_login = client.post(
            "/api/v1/auth/login",
            headers=_origin_headers(login.json()["csrf_token"]),
            json={"email": "safe-log@example.com", "password": "wrong-password"},
        )

    assert login.status_code == 200
    assert failed_login.status_code == 401
    success_record = next(
        record
        for record in caplog.records
        if getattr(record, "auth_event", None) == "authentication_login_succeeded"
    )
    failure_record = next(
        record
        for record in caplog.records
        if getattr(record, "auth_event", None) == "authentication_login_failed"
    )
    assert success_record.status_code == 200
    assert failure_record.status_code == 401
    assert failure_record.auth_reason == "invalid_credentials"
    assert success_record.request_id
    diagnostic_output = caplog.text
    assert "wrong-password" not in diagnostic_output
    assert "password123" not in diagnostic_output
    assert login.json()["csrf_token"] not in diagnostic_output
    assert login.cookies.get(settings.auth_cookie_name) not in diagnostic_output


def test_registration_is_rate_limited(client):
    for index in range(5):
        response = client.post(
            "/api/v1/auth/register",
            headers=_preauth_headers(client),
            json={"email": f"limited-{index}@example.com", "password": "password123"},
        )
        assert response.status_code == 200

    limited = client.post(
        "/api/v1/auth/register",
        headers=_preauth_headers(client),
        json={"email": "limited-5@example.com", "password": "password123"},
    )
    assert limited.status_code == 429


def test_bad_login_and_cross_origin_login_are_rejected(client):
    preauth_headers = _preauth_headers(client)
    missing_user = client.post(
        "/api/v1/auth/login",
        headers=preauth_headers,
        json={"email": "missing@example.com", "password": "password123"},
    )
    cross_origin = client.post(
        "/api/v1/auth/login",
        headers={
            "Origin": "https://attacker.example",
            "X-CSRF-Token": preauth_headers["X-CSRF-Token"],
        },
        json={"email": "missing@example.com", "password": "password123"},
    )

    assert missing_user.status_code == 401
    assert missing_user.json()["error"]["code"] == "INVALID_CREDENTIALS"
    assert cross_origin.status_code == 403
    assert cross_origin.json()["error"]["code"] == "CSRF_FAILED"


def test_login_rejects_missing_or_mismatched_csrf(client):
    registration = client.post(
        "/api/v1/auth/register",
        headers=_preauth_headers(client),
        json={"email": "csrf-login@example.com", "password": "password123"},
    )
    assert registration.status_code == 200
    client.cookies.clear()

    missing_token = client.post(
        "/api/v1/auth/login",
        headers={"Origin": settings.cors_origin},
        json={"email": "csrf-login@example.com", "password": "password123"},
    )
    csrf_headers = _preauth_headers(client)
    mismatched_token = client.post(
        "/api/v1/auth/login",
        headers={**csrf_headers, "X-CSRF-Token": "not-the-cookie-token"},
        json={"email": "csrf-login@example.com", "password": "password123"},
    )

    assert missing_token.status_code == 403
    assert missing_token.json()["error"]["code"] == "CSRF_FAILED"
    assert mismatched_token.status_code == 403
    assert mismatched_token.json()["error"]["code"] == "CSRF_FAILED"


def test_explicit_preview_origin_can_bootstrap_csrf_and_register(
    monkeypatch,
):
    preview_origin = "https://scanner-preview.vercel.app"
    monkeypatch.setattr(settings, "cors_origin_allowlist", preview_origin)

    with TestClient(create_app()) as preview_client:
        csrf = preview_client.get(
            "/api/v1/auth/csrf",
            headers={"Origin": preview_origin},
        )
        assert csrf.status_code == 200
        assert csrf.headers["access-control-allow-origin"] == preview_origin
        assert csrf.headers["access-control-allow-credentials"] == "true"

        registration = preview_client.post(
            "/api/v1/auth/register",
            headers={
                "Origin": preview_origin,
                "X-CSRF-Token": csrf.json()["csrf_token"],
            },
            json={"email": "preview@example.com", "password": "password123"},
        )
        assert registration.status_code == 200
        preview_client.cookies.clear()

        login_csrf = preview_client.get(
            "/api/v1/auth/csrf",
            headers={"Origin": preview_origin},
        ).json()["csrf_token"]
        login = preview_client.post(
            "/api/v1/auth/login",
            headers={
                "Origin": preview_origin,
                "X-CSRF-Token": login_csrf,
            },
            json={"email": "preview@example.com", "password": "password123"},
        )

    assert login.status_code == 200
    assert login.headers["access-control-allow-origin"] == preview_origin


def test_production_and_explicit_preview_origins_can_register(monkeypatch):
    production_origin = "https://ai-smart-expiry-scanner-project-ibw.vercel.app"
    preview_origin = (
        "https://ai-smart-expiry-scanner-project-ibwr-32osbm3to-ka-8e70.vercel.app"
    )
    monkeypatch.setattr(settings, "cors_origin", production_origin)
    monkeypatch.setattr(settings, "cors_origin_allowlist", preview_origin)

    with TestClient(create_app()) as origin_client:
        for index, origin in enumerate((production_origin, preview_origin)):
            csrf = origin_client.get(
                "/api/v1/auth/csrf",
                headers={"Origin": origin},
            )
            assert csrf.status_code == 200
            assert csrf.headers["access-control-allow-origin"] == origin

            registration = origin_client.post(
                "/api/v1/auth/register",
                headers={
                    "Origin": origin,
                    "X-CSRF-Token": csrf.json()["csrf_token"],
                },
                json={
                    "email": f"allowed-origin-{index}@example.com",
                    "password": "password123",
                },
            )
            assert registration.status_code == 200
            assert registration.headers["access-control-allow-origin"] == origin
            origin_client.cookies.clear()


def test_origin_rejection_logs_safe_request_context(client, caplog):
    csrf_token = client.get(
        "/api/v1/auth/csrf",
        headers={"Origin": settings.cors_origin},
    ).json()["csrf_token"]
    rejected_origin = "https://untrusted.example"

    with caplog.at_level(logging.WARNING, logger="app.security"):
        response = client.post(
            "/api/v1/auth/register",
            headers={
                "Origin": rejected_origin,
                "Referer": "https://untrusted.example/register?token=must-not-be-logged",
                "Host": "testserver",
                "X-CSRF-Token": "csrf-header-must-not-be-logged",
            },
            json={"email": "rejected@example.com", "password": "password123"},
        )

    assert response.status_code == 403
    record = next(
        record
        for record in caplog.records
        if getattr(record, "auth_event", None) == "request_origin_rejected"
    )
    assert record.origin == rejected_origin
    assert record.referer == rejected_origin
    assert record.host == "testserver"
    assert record.rejection_reason == "origin_not_allowlisted"
    formatted = JsonFormatter().format(record)
    assert csrf_token not in formatted
    assert "must-not-be-logged" not in formatted
    assert "csrf-header-must-not-be-logged" not in formatted


def test_origin_log_fields_are_sanitized_and_bounded():
    assert _origin_for_log("https://preview.example/path?token=hidden") == (
        "https://preview.example"
    )
    assert _origin_for_log("https://user:password@preview.example") == (
        "<invalid-origin>"
    )
    assert _origin_for_log("x" * 513) == "<invalid-origin>"
    assert _header_for_log("safe\r\nforged") == "safe??forged"
    assert _header_for_log("x" * 513) == "x" * 512


def test_missing_origin_is_rejected_even_when_referer_is_allowed(client, caplog):
    with caplog.at_level(logging.WARNING, logger="app.security"):
        response = client.post(
            "/api/v1/auth/register",
            headers={"Referer": settings.cors_origin + "/register"},
            json={"email": "missing-origin@example.com", "password": "password123"},
        )

    assert response.status_code == 403
    record = next(
        record
        for record in caplog.records
        if getattr(record, "auth_event", None) == "request_origin_rejected"
    )
    assert record.origin is None
    assert record.referer == settings.cors_origin
    assert record.rejection_reason == "origin_missing"


def test_csrf_bootstrap_and_login_reject_untrusted_origin(client):
    untrusted_origin = "https://untrusted.vercel.app"
    csrf = client.get(
        "/api/v1/auth/csrf",
        headers={"Origin": untrusted_origin},
    )
    login = client.post(
        "/api/v1/auth/login",
        headers={
            "Origin": untrusted_origin,
            "X-CSRF-Token": "attacker-controlled",
        },
        json={"email": "person@example.com", "password": "password123"},
    )

    assert csrf.status_code == 403
    assert login.status_code == 403
    assert login.json()["error"]["code"] == "CSRF_FAILED"


def test_production_cookie_flags_are_secure_host_only_and_path_scoped(
    monkeypatch,
):
    monkeypatch.setattr(settings, "auth_cookie_secure", True)
    monkeypatch.setattr(settings, "auth_cookie_samesite", "lax")

    with TestClient(create_app(), base_url="https://testserver") as secure_client:
        response = secure_client.post(
            "/api/v1/auth/register",
            headers=_preauth_headers(secure_client),
            json={"email": "secure-cookie@example.com", "password": "password123"},
        )

    assert response.status_code == 200
    cookies = response.headers.get_list("set-cookie")
    auth_cookie = next(
        cookie
        for cookie in cookies
        if cookie.startswith(f"{settings.auth_cookie_name}=")
    )
    csrf_cookie = next(
        cookie
        for cookie in cookies
        if cookie.startswith(f"{settings.csrf_cookie_name}=")
    )
    for cookie in (auth_cookie, csrf_cookie):
        assert "secure" in cookie.lower()
        assert "httponly" in cookie.lower()
        assert "samesite=lax" in cookie.lower()
        assert "path=/api/v1" in cookie.lower()
        assert "domain=" not in cookie.lower()


def test_cookie_authenticated_mutations_require_csrf(client):
    registration = client.post(
        "/api/v1/auth/register",
        headers=_preauth_headers(client),
        json={"email": "csrf@example.com", "password": "password123"},
    )
    payload = {
        "invoice_fingerprint": "a" * 64,
        "items": [
            {
                "product_name": "Cereal",
                "category": "food",
                "expiry_date": "2027-01-01",
                "date_source": "printed",
            }
        ],
    }

    rejected = client.post(
        "/api/v1/scans/import",
        headers={"Origin": settings.cors_origin},
        json=payload,
    )
    cross_origin = client.post(
        "/api/v1/scans/import",
        headers={
            "Origin": "https://attacker.example",
            "X-CSRF-Token": registration.json()["csrf_token"],
        },
        json=payload,
    )
    saved = client.post(
        "/api/v1/scans/import",
        headers=_origin_headers(registration.json()["csrf_token"]),
        json=payload,
    )

    assert rejected.status_code == 403
    assert rejected.json()["error"]["code"] == "CSRF_FAILED"
    assert cross_origin.status_code == 403
    assert cross_origin.json()["error"]["code"] == "CSRF_FAILED"
    assert saved.status_code == 200
    assert saved.json()["inserted"] == 1


def test_logout_clears_cookies_and_revokes_the_jwt(client):
    registration = client.post(
        "/api/v1/auth/register",
        headers=_preauth_headers(client),
        json={"email": "logout@example.com", "password": "password123"},
    )
    token = client.cookies.get(settings.auth_cookie_name)
    assert token

    logout = client.post(
        "/api/v1/auth/logout",
        headers=_origin_headers(registration.json()["csrf_token"]),
    )
    assert logout.status_code == 200
    assert logout.json() == {"logged_out": True}
    assert client.cookies.get(settings.auth_cookie_name) is None
    assert client.get("/api/v1/dashboard/summary").status_code == 401

    client.cookies.set(settings.auth_cookie_name, token, path="/api/v1")
    replay = client.get("/api/v1/auth/session")
    assert replay.status_code == 401
    assert replay.json()["error"]["code"] == "UNAUTHORIZED"


def test_logout_revokes_bearer_token(client):
    registration = client.post(
        "/api/v1/auth/register",
        headers=_preauth_headers(client),
        json={"email": "bearer-logout@example.com", "password": "password123"},
    )
    token = client.cookies.get(settings.auth_cookie_name)
    assert token
    client.cookies.clear()
    bearer_headers = {"Authorization": f"Bearer {token}"}

    session = client.get("/api/v1/auth/session", headers=bearer_headers)
    assert session.status_code == 200

    logout = client.post(
        "/api/v1/auth/logout",
        headers={
            **_origin_headers(registration.json()["csrf_token"]),
            **bearer_headers,
        },
    )
    assert logout.status_code == 200
    assert logout.json() == {"logged_out": True}

    replay = client.get("/api/v1/auth/session", headers=bearer_headers)
    assert replay.status_code == 401
    assert replay.json()["error"]["code"] == "UNAUTHORIZED"


def test_expired_cookie_session_is_rejected(client):
    expired_token = jwt.encode(
        {
            "sub": str(uuid4()),
            "iat": datetime.now(UTC) - timedelta(minutes=31),
            "exp": datetime.now(UTC) - timedelta(minutes=1),
            "jti": str(uuid4()),
        },
        settings.jwt_secret,
        algorithm="HS256",
    )
    client.cookies.set(settings.auth_cookie_name, expired_token, path="/api/v1")

    response = client.get("/api/v1/auth/session")

    assert response.status_code == 401
    assert response.json()["error"]["code"] == "UNAUTHORIZED"


def test_credentialed_cors_uses_the_configured_origin(client):
    response = client.options(
        "/api/v1/products",
        headers={
            "Origin": settings.cors_origin,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type,x-csrf-token",
        },
    )

    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == settings.cors_origin
    assert response.headers["access-control-allow-credentials"] == "true"
    assert response.headers["access-control-allow-origin"] != "*"


def test_access_token_has_revocable_id_and_configured_expiry():
    token = create_access_token(uuid4())
    payload = jwt.decode(token, settings.jwt_secret, algorithms=["HS256"])

    assert payload["jti"]
    assert payload["exp"] - payload["iat"] == settings.access_token_expire_minutes * 60
