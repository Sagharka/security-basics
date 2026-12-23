from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app import main
from app.database import connect, create_tables, get_db

ALLOWED = "http://localhost:3000"
NOT_ALLOWED = "http://evil.example"


@pytest.fixture
def client():
    """Fresh in-memory database and rate limit; items.db is not touched."""
    connection = connect(":memory:")
    create_tables(connection)
    main.request_times.clear()
    main.app.dependency_overrides[get_db] = lambda: connection
    yield TestClient(main.app)
    main.app.dependency_overrides.clear()
    main.request_times.clear()
    connection.close()


# ---------- Sanitization ----------


@pytest.mark.parametrize(
    "sent, stored",
    [
        ("  Phone  ", "Phone"),
        ("<script>alert(1)</script>Phone", "alert(1)Phone"),
        ("<b>Big</b> phone", "Big phone"),
        ("<<b>script>Phone", "Phone"),  # a tag hidden inside another tag
        ("Phone <img src=x onerror=alert(1)", "Phone"),  # tag never closed
        ("3 < 5", "3 < 5"),  # not a tag
    ],
)
def test_html_is_removed(client, sent, stored):
    response = client.post("/items", json={"name": sent, "description": sent})
    assert response.status_code == 201
    expected = {"id": 1, "name": stored, "description": stored}
    assert response.json() == expected
    assert client.get("/items").json() == [expected]


@pytest.mark.parametrize("name", ["", "   ", "<script></script>"])
def test_empty_name_is_422(client, name):
    assert client.post("/items", json={"name": name}).status_code == 422


def test_description_is_optional(client):
    assert client.post("/items", json={"name": "Phone"}).json()["description"] is None


# ---------- SQL injection ----------


def test_search_is_safe_from_sql_injection(client):
    client.post("/items", json={"name": "Phone"})
    client.post("/items", json={"name": "Laptop"})

    found = client.get("/items", params={"search": "Pho"}).json()
    assert [item["name"] for item in found] == ["Phone"]

    for attack in ("' OR '1'='1", "'; DROP TABLE items; --"):
        assert client.get("/items", params={"search": attack}).json() == []
    assert len(client.get("/items").json()) == 2  # the table is still there


# ---------- CORS ----------


def test_only_known_origins_are_allowed(client):
    allowed = client.get("/items", headers={"Origin": ALLOWED})
    blocked = client.get("/items", headers={"Origin": NOT_ALLOWED})
    assert allowed.headers["access-control-allow-origin"] == ALLOWED
    assert "access-control-allow-origin" not in blocked.headers


@pytest.mark.parametrize("method, status", [("POST", 200), ("DELETE", 400)])
def test_only_used_methods_are_allowed(client, method, status):
    headers = {"Origin": ALLOWED, "Access-Control-Request-Method": method}
    assert client.options("/items", headers=headers).status_code == status


# ---------- Rate limit ----------


def test_request_11_is_429(client):
    statuses = [client.get("/items").status_code for _ in range(11)]
    assert statuses == [200] * 10 + [429]

    limited = client.get("/items", headers={"Origin": ALLOWED})
    assert limited.json() == {"detail": "Too Many Requests"}
    assert 1 <= int(limited.headers["retry-after"]) <= 60
    assert limited.headers["access-control-allow-origin"] == ALLOWED

    assert client.get("/openapi.json").status_code == 200  # docs still open


def test_requests_are_allowed_again_after_one_minute(client, monkeypatch):
    clock = SimpleNamespace(now=1000.0)
    monkeypatch.setattr(main, "time", SimpleNamespace(monotonic=lambda: clock.now))
    for _ in range(10):
        client.get("/items")
    clock.now += 59
    assert client.get("/items").status_code == 429
    clock.now += 1
    assert client.get("/items").status_code == 200
