from importlib.metadata import PackageNotFoundError
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from certsilo.api import system
from certsilo.api.deps import require_user
from certsilo.config import Settings, get_settings
from certsilo.main import app


def _script(path, body, mode=0o755):
    path.write_text(f"#!/bin/sh\n{body}\n")
    path.chmod(mode)
    return path


@pytest.fixture
def overview(tmp_path):
    lego = _script(tmp_path / "lego", "echo 'lego version 5.9.0 linux/amd64'")

    def _get(pass_cli) -> dict:
        settings = Settings(
            encryption_key="x" * 16, lego_bin=str(lego), proton_pass_bin=str(pass_cli)
        )
        app.dependency_overrides[get_settings] = lambda: settings
        app.dependency_overrides[require_user] = lambda: SimpleNamespace(role="admin")
        response = TestClient(app).get("/api/system")
        assert response.status_code == 200
        return {c["id"]: c for c in response.json()["components"]}

    yield _get
    app.dependency_overrides.clear()


def test_requires_login():
    assert TestClient(app).get("/api/system").status_code == 401
    assert TestClient(app).get("/api/system/version").status_code == 401


@pytest.mark.parametrize(
    ("content", "expected"), [("feat/x+1a2b3c4\n", "feat/x+1a2b3c4"), ("\n", None), (None, None)]
)
def test_app_version(tmp_path, content, expected):
    path = tmp_path / "VERSION"
    if content is not None:
        path.write_text(content)
    settings = Settings(encryption_key="x" * 16, version_file=path)
    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[require_user] = lambda: SimpleNamespace(role="viewer")
    try:
        assert TestClient(app).get("/api/system/version").json() == {"version": expected}
    finally:
        app.dependency_overrides.clear()


def test_versions(overview, tmp_path):
    cli = _script(tmp_path / "pass-cli", "echo 'pass-cli 1.2.3'")
    result = overview(cli)
    ids = list(result)
    assert ids[:5] == ["python", "uv", "lego", "pass_cli", "apprise"]
    # SDKs follow in provider registration order.
    assert set(ids[5:]) == {"gcp_secret_manager", "onepassword", "bitwarden"}
    assert result["python"]["status"] == "ok"
    assert result["lego"]["version"] == "5.9.0"
    assert result["pass_cli"] == {
        "id": "pass_cli",
        "name": "Proton Pass CLI",
        "status": "ok",
        "version": "1.2.3",
    }


def test_secret_manager_sdks(overview, tmp_path, monkeypatch):
    def _version(name):
        if name == "bitwarden-sdk":
            raise PackageNotFoundError(name)
        versions = {"google-cloud-secret-manager": "2.33.0", "onepassword-sdk": "0.5.0"}
        return versions.get(name, "1.0")

    monkeypatch.setattr(system, "version", _version)
    result = overview(tmp_path / "nope")
    assert result["gcp_secret_manager"]["version"] == "2.33.0"
    assert result["onepassword"]["version"] == "0.5.0"
    assert (result["bitwarden"]["status"], result["bitwarden"]["version"]) == ("missing", None)


def test_binary_not_mounted(overview, tmp_path):
    cli = overview(tmp_path / "nope")["pass_cli"]
    assert (cli["status"], cli["version"]) == ("missing", None)


@pytest.mark.parametrize(
    ("body", "mode"),
    [("echo 1.2.3", 0o644), ("echo 1.2.3; exit 1", 0o755), ("echo hello", 0o755)],
    ids=["not-executable", "fails", "no-version"],
)
def test_binary_present_but_unusable(overview, tmp_path, body, mode):
    cli = overview(_script(tmp_path / "pass-cli", body, mode))["pass_cli"]
    assert (cli["status"], cli["version"]) == ("error", None)


def test_binary_timeout(overview, tmp_path, monkeypatch):
    monkeypatch.setattr(system, "VERSION_TIMEOUT_SECONDS", 0.2)
    cli = overview(_script(tmp_path / "pass-cli", "exec sleep 5"))["pass_cli"]
    assert cli["status"] == "error"


def test_child_does_not_get_certsilo_env(overview, tmp_path, monkeypatch):
    monkeypatch.setenv("CERTSILO_ENCRYPTION_KEY", "9.9.9-leaked-encryption-key")
    cli = _script(tmp_path / "pass-cli", 'echo "${CERTSILO_ENCRYPTION_KEY:-1.0.0}"')
    assert overview(cli)["pass_cli"]["version"] == "1.0.0"
