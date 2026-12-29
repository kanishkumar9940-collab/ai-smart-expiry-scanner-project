from uuid import uuid4

import pytest

from app.core.config import settings


@pytest.mark.parametrize(
    ("method", "path", "kwargs"),
    [
        ("get", "/api/v1/products", {}),
        ("get", "/api/v1/scans", {}),
        ("get", "/api/v1/dashboard/summary", {}),
        ("post", "/api/v1/chat", {"json": {"question": "List my products"}}),
        ("get", f"/api/v1/products/{uuid4()}/image", {}),
    ],
)
def test_user_data_endpoints_reject_unauthenticated_requests(
    client,
    method,
    path,
    kwargs,
):
    response = getattr(client, method)(path, **kwargs)

    assert response.status_code == 401
    assert response.json()["error"]["code"] == "UNAUTHORIZED"


def test_unauthenticated_dashboard_logs_safe_failure_reason(client, caplog):
    client.cookies.set(
        settings.auth_cookie_name,
        "test-invalid-jwt",
        path="/api/v1",
    )
    response = client.get("/api/v1/dashboard/summary")

    assert response.status_code == 401
    failure_record = next(
        record
        for record in caplog.records
        if getattr(record, "auth_reason", None) == "invalid_or_expired_token"
    )
    assert failure_record.auth_event == "authentication_failed"
    assert failure_record.status_code == 401
    assert failure_record.path == "/api/v1/dashboard/summary"
    assert "test-invalid-jwt" not in caplog.text
