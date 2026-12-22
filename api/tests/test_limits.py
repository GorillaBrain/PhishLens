"""The scan limit and size limit must answer with a clear message, not a server error."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from api import config, main


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(main, "_rate_limiter", main.RateLimiter(max_requests=2, window_seconds=60))
    return TestClient(main.app, raise_server_exceptions=False)


def test_too_many_scans_returns_429(client):
    codes = [client.post("/api/scan", json={"url": "https://example.com"}).status_code for _ in range(3)]
    assert codes == [200, 200, 429]


def test_oversized_request_returns_413(client):
    big = "x" * (config.MAX_REQUEST_BODY_BYTES + 1)
    assert client.post("/api/scan", content=big).status_code == 413
