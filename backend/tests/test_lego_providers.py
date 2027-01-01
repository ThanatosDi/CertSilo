import re
import shutil
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from certsilo.api.deps import require_user
from certsilo.config import Settings, get_settings
from certsilo.lego.providers import EnvVar, list_providers, parse_provider, reads_file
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


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("GCE_SERVICE_ACCOUNT_FILE", True),
        ("TRANSIP_PRIVATE_KEY_PATH", True),
        ("TF_VAR_private_key_path", True),
        ("ACME_DNS_STORAGE_PATH", True),
        ("AZURE_CLIENT_CERTIFICATE_PATH", True),
        ("INFOBLOX_CA_CERTIFICATE", True),
        ("HYPERONE_PASSPORT_LOCATION", True),
        ("AKAMAI_EDGERC", True),
        ("AWS_CA_BUNDLE", True),
        ("OS_CACERT", True),
        ("OS_KEY", True),
        ("KUBECONFIG", True),
        ("REGRU_TLS_CERT", False),
        ("REGRU_TLS_KEY", False),
        ("CF_API_KEY", False),
        ("AKAMAI_EDGERC_SECTION", False),
        ("DIRECTADMIN_API_URL", False),
    ],
)
def test_variables_that_name_a_file(name, expected):
    assert reads_file(name) is expected


@pytest.mark.skipif(shutil.which("lego") is None, reason="needs lego")
def test_no_variable_of_the_installed_lego_names_a_file():
    """By their descriptions, so that new names are noticed after an update of lego."""
    list_providers.cache_clear()
    listed = {
        v.name: v.description for p in list_providers("lego") for v in p.credentials + p.options
    }
    list_providers.cache_clear()
    assert len(listed) > 500
    suspicious = {
        name
        for name, text in listed.items()
        # The AWS variables mention files that are not supported.
        if re.search(r"\b(file|path|directory)\b", text, re.IGNORECASE)
        and "config file" not in text
    }
    assert suspicious == set()
