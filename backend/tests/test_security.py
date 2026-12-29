import pytest
from fastapi import FastAPI, Response
from fastapi.testclient import TestClient

from certsilo.config import Settings
from certsilo.main import app as real_app
from certsilo.security import CSP, SecurityMiddleware
from certsilo.spa import mount_spa


def make_client(tmp_path=None, **values) -> TestClient:
    settings = Settings(encryption_key="x" * 16, **values)
    app = FastAPI(openapi_url="/openapi.json" if settings.enable_docs else None)
    app.add_middleware(SecurityMiddleware, settings=settings)

    @app.get("/api/thing")
    @app.post("/api/thing")
    @app.delete("/api/thing")
    def thing(response: Response, cache: str | None = None) -> dict:
        if cache:
            response.headers["Cache-Control"] = cache
        return {"secret_route": True}

    if tmp_path:
        (tmp_path / "index.html").write_text("<div id=app></div>")
        mount_spa(app, tmp_path)
    return TestClient(app, base_url="https://silo.example.com")


# --- headers -----------------------------------------------------------------------


def test_headers(tmp_path):
    client = make_client(tmp_path)
    for path in ("/", "/api/thing", "/api/missing", "/docs"):
        headers = client.get(path).headers
        assert headers["x-content-type-options"] == "nosniff"
        assert headers["x-frame-options"] == "DENY"
        assert headers["referrer-policy"] == "no-referrer"
        assert headers["content-security-policy"] == CSP


def test_api_responses_are_not_stored(tmp_path):
    client = make_client(tmp_path)
    assert client.get("/api/thing").headers["cache-control"] == "no-store"
    assert client.get("/api/missing").headers["cache-control"] == "no-store"
    assert client.get("/api/thing?cache=max-age%3D5").headers["cache-control"] == "max-age=5"
    assert client.get("/").headers["cache-control"] == "no-cache"


def test_the_real_app_uses_it():
    response = TestClient(real_app).post("/api/auth/logout", headers={"Origin": "https://evil"})
    assert response.status_code == 403
    assert response.headers["x-frame-options"] == "DENY"


# --- API documentation ---------------------------------------------------------------


def test_docs_are_off_by_default(tmp_path):
    client = make_client(tmp_path)
    assert client.get("/openapi.json").status_code == 404
    for path in ("/docs", "/redoc"):  # the web UI
        assert "id=app" in client.get(path).text


def test_docs_can_be_turned_on(tmp_path):
    client = make_client(tmp_path, enable_docs=True)
    assert "/api/thing" in client.get("/openapi.json").json()["paths"]
    for path in ("/docs", "/redoc"):
        response = client.get(path)
        assert "openapi.json" in response.text
        # Their scripts come from a CDN.
        assert "content-security-policy" not in response.headers


# --- requests from other websites ------------------------------------------------------

HERE = "https://silo.example.com"


@pytest.mark.parametrize(
    ("settings", "headers", "allowed"),
    [
        # Neither header: not a browser.
        ({}, {}, True),
        ({}, {"Origin": HERE}, True),
        ({}, {"Origin": "https://SILO.example.com:443"}, True),
        ({}, {"Origin": HERE, "Host": "silo.example.com:443"}, True),
        ({}, {"Origin": "https://silo.example.com:8443"}, False),
        ({}, {"Origin": f"{HERE}:8443", "Host": "silo.example.com:8443"}, True),
        ({}, {"Origin": "https://other.example.com"}, False),
        ({}, {"Origin": "https://silo.example.com.evil.test"}, False),
        ({}, {"Origin": "null"}, False),
        ({}, {"Origin": ""}, False),
        ({}, {"Origin": "https://"}, False),
        ({}, {"Origin": "https://silo.example.com:x"}, False),
        ({}, {"Origin": "https://me@silo.example.com"}, False),
        # The Origin decides, whatever the other header says.
        ({}, {"Origin": "https://other.example.com", "Sec-Fetch-Site": "same-origin"}, False),
        # The Secure cookie is not sent over plain HTTP, except to localhost.
        ({}, {"Origin": "http://silo.example.com"}, False),
        ({"cookie_secure": False}, {"Origin": "http://silo.example.com"}, True),
        ({}, {"Origin": "http://localhost:8080", "Host": "localhost:8080"}, True),
        ({}, {"Origin": "http://localhost:5173", "Host": "localhost:8000"}, False),
        ({"cookie_secure": False}, {"Origin": "http://[::1]:80", "Host": "[::1]"}, True),
        # CERTSILO_PUBLIC_URL replaces the Host header, which a proxy may have changed.
        ({"public_url": HERE}, {"Origin": HERE, "Host": "certsilo:8000"}, True),
        ({"public_url": HERE}, {"Origin": "https://certsilo", "Host": "certsilo"}, False),
        ({"public_url": HERE}, {"Origin": "http://silo.example.com"}, False),
        # Without an Origin.
        ({}, {"Sec-Fetch-Site": "same-origin"}, True),
        ({}, {"Sec-Fetch-Site": "none"}, True),
        ({}, {"Sec-Fetch-Site": "same-site"}, False),
        ({}, {"Sec-Fetch-Site": "cross-site"}, False),
    ],
)
def test_other_websites_cannot_change_anything(settings, headers, allowed):
    client = make_client(**settings)
    for method in ("POST", "DELETE"):
        response = client.request(method, "/api/thing", headers=headers)
        assert response.status_code == (200 if allowed else 403), response.text
    # Reading is harmless: the other website cannot see the response.
    assert client.get("/api/thing", headers=headers).status_code == 200
