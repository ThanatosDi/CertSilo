import pytest

from certsilo.secrets.base import InvalidSecretRef
from certsilo.secrets.registry import all_backend_classes, get_backend_class

PAT = "pst_" + "a" * 64 + "::" + "S2V5LWtleQ"


def test_all_providers_registered():
    types = {cls.type for cls in all_backend_classes()}
    assert types == {"proton_pass", "gcp_secret_manager", "onepassword", "bitwarden"}


def test_credentials_schema_marks_secrets_as_password():
    for cls in all_backend_classes():
        props = cls.Credentials.model_json_schema()["properties"]
        assert any(p.get("format") == "password" for p in props.values()), cls.type


CASES = {
    "proton_pass": (
        {"personal_access_token": PAT},
        ["pass://Infra/Cloudflare/api_token", "pass://My Vault/My Item/Sec.field"],
        ["pass://Infra/Cloudflare", "pass://Infra/Cloudflare/", "op://a/b/c", "pass://"],
    ),
    "gcp_secret_manager": (
        {"service_account_json": "{}"},
        ["projects/p/secrets/s/versions/latest", "projects/p/secrets/s/versions/3"],
        ["projects/p/secrets/s", "secrets/s/versions/1"],
    ),
    "onepassword": (
        {"service_account_token": "ops_x"},
        ["op://Infra/Cloudflare/credential", "op://v/i/section/field"],
        ["op://v/i", "pass://v/i/f", "v/i/f"],
    ),
    "bitwarden": (
        {"access_token": "0.x"},
        ["3f2a7c1e-0b9d-4c8e-9a51-6d2e8f4b7a10"],
        ["not-a-uuid", ""],
    ),
}


@pytest.mark.parametrize("type_", CASES)
def test_validate_ref(type_):
    creds, good, bad = CASES[type_]
    backend = get_backend_class(type_).from_dict(creds)
    assert backend.ref_example
    for ref in good:
        backend.validate_ref(ref)
    for ref in bad:
        with pytest.raises(InvalidSecretRef):
            backend.validate_ref(ref)
