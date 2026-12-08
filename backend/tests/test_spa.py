from pathlib import Path

import pytest
from fastapi import APIRouter, FastAPI
from fastapi.testclient import TestClient

from certsilo.spa import mount_spa


@pytest.fixture
def dist(tmp_path: Path) -> Path:
    (tmp_path / "index.html").write_text("<!doctype html><div id=app></div>")
    (tmp_path / "favicon.svg").write_text("<svg/>")
    (tmp_path / "assets").mkdir()
    (tmp_path / "assets" / "index-abc123.js").write_text("console.log(1)")
    return tmp_path


@pytest.fixture
def client(dist: Path) -> TestClient:
    app = FastAPI()
    api = APIRouter(prefix="/api")

    @api.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    app.include_router(api)
    assert mount_spa(app, dist)
    return TestClient(app)


def test_api_routes_win(client: TestClient) -> None:
    assert client.get("/api/health").json() == {"status": "ok"}
    assert client.get("/openapi.json").status_code == 200
    assert client.get("/docs").status_code == 200


def test_unknown_api_path_is_404_not_index(client: TestClient) -> None:
    r = client.get("/api/nope")
    assert r.status_code == 404
    assert "id=app" not in r.text


def test_root_serves_index_no_cache(client: TestClient) -> None:
    r = client.get("/")
    assert r.status_code == 200
    assert "id=app" in r.text
    assert r.headers["cache-control"] == "no-cache"


@pytest.mark.parametrize("path", ["/dns-providers", "/settings/secret-managers"])
def test_client_routes_fall_back_to_index(client: TestClient, path: str) -> None:
    r = client.get(path)
    assert r.status_code == 200
    assert "id=app" in r.text
    assert r.headers["cache-control"] == "no-cache"


def test_static_files(client: TestClient) -> None:
    assert client.get("/favicon.svg").text == "<svg/>"
    r = client.get("/assets/index-abc123.js")
    assert r.status_code == 200
    assert "immutable" in r.headers["cache-control"]


def test_missing_asset_is_404(client: TestClient) -> None:
    assert client.get("/assets/missing.js").status_code == 404


def test_path_traversal_blocked(client: TestClient, dist: Path) -> None:
    (dist.parent / "secret.txt").write_text("nope")
    r = client.get("/../secret.txt")
    assert "nope" not in r.text


def test_not_mounted_without_build(tmp_path: Path) -> None:
    app = FastAPI()
    assert not mount_spa(app, None)
    assert not mount_spa(app, tmp_path)
