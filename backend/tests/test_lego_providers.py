from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from certsilo.api.deps import require_user
from certsilo.config import Settings, get_settings
from certsilo.lego.providers import EnvVar, list_providers, parse_provider
from certsilo.main import app

FAKE_LEGO = """#!/bin/sh
echo x >> "{log}"
case "$3" in
  "") printf 'Supported DNS providers:\\n  route53, cloudflare, exec, manual, odd\\n' ;;
  route53) printf "Configuration for Amazon Route 53.\\nCode:   'route53'\\n" ;;
  cloudflare) printf "Configuration for Cloudflare.\\nCode:   'cloudflare'\\n" ;;
  *) echo "something else" ;;
esac
"""


@pytest.fixture
def get_types(tmp_path):
    list_providers.cache_clear()
    settings = Settings(encryption_key="x" * 16, lego_bin=str(tmp_path / "lego"))
    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[require_user] = lambda: SimpleNamespace(role="admin")
    yield lambda: TestClient(app).get("/api/dns-providers/types")
    app.dependency_overrides.clear()
    list_providers.cache_clear()


def _install(tmp_path):
    lego, log = tmp_path / "lego", tmp_path / "calls"
    lego.write_text(FAKE_LEGO.format(log=log))
    lego.chmod(0o755)
    return log


def test_requires_login():
    assert TestClient(app).get("/api/dns-providers/types").status_code == 401


def test_names_sorted_without_excluded_and_cached(get_types, tmp_path):
    log = _install(tmp_path)
    expected = [
        {"code": "route53", "name": "Amazon Route 53", "credentials": [], "options": []},
        {"code": "cloudflare", "name": "Cloudflare", "credentials": [], "options": []},
        # No display name: falls back to the code.
        {"code": "odd", "name": "odd", "credentials": [], "options": []},
    ]
    assert get_types().json() == expected
    calls = log.read_text()
    assert get_types().json() == expected
    assert log.read_text() == calls


def test_parse_env_vars():
    provider = parse_provider(
        "gcloud",
        """Configuration for Google Cloud.
Code:   'gcloud'

Credentials:
  - "Application Default Credentials":  [Documentation](https://example.com)
  - "GCE_PROJECT":                      Project name (by default: "auto")
  - "TF_VAR_region":
  - "GCE_SERVICE_ACCOUNT_FILE":         Account file path

Additional Configuration:
  - "GCE_TTL":  The TTL (Default: 120)

More information: https://go-acme.github.io/lego/dns/gcloud
""",
    )
    assert provider.credentials == (
        EnvVar("GCE_PROJECT", 'Project name (by default: "auto")'),
        EnvVar("TF_VAR_region", ""),
    )
    assert provider.options == (EnvVar("GCE_TTL", "The TTL (Default: 120)"),)


def test_failure_is_503_and_not_cached(get_types, tmp_path):
    assert get_types().status_code == 503
    _install(tmp_path)
    assert get_types().status_code == 200
