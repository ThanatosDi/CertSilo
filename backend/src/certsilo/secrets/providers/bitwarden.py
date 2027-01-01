"""Bitwarden Secrets Manager (``bitwarden-sdk``, extra ``bitwarden``).

Uses a machine-account access token. Not the Password Manager / ``bw`` CLI.
Ref = secret UUID.
"""

import re
import uuid
from typing import Annotated

from pydantic import AfterValidator, BaseModel, SecretStr

from certsilo.config import get_settings
from certsilo.secrets.base import (
    ExternalSecretBackend,
    InvalidSecretRef,
    SecretBackendError,
    SecretResolveError,
    failure,
)
from certsilo.secrets.registry import register
from certsilo.url_guard import check_outbound_url


def _check_url(url: str) -> str:
    check_outbound_url(url, get_settings().outbound_allow_hosts)
    return url


# Checked whenever the model is built: when it is entered, and before every use.
ServerUrl = Annotated[str, AfterValidator(_check_url)]


class BitwardenCredentials(BaseModel):
    access_token: SecretStr
    """Machine account access token with read access to the project holding the secrets."""
    # Defaults = US cloud. EU: https://api.bitwarden.eu / https://identity.bitwarden.eu.
    # Self-hosted: https://<host>/api and https://<host>/identity
    api_url: ServerUrl = "https://api.bitwarden.com"
    identity_url: ServerUrl = "https://identity.bitwarden.com"


@register
class BitwardenSecretsManagerBackend(ExternalSecretBackend):
    type = "bitwarden"
    display_name = "Bitwarden Secrets Manager"
    distribution = "bitwarden-sdk"
    ref_example = "3f2a7c1e-0b9d-4c8e-9a51-6d2e8f4b7a10"
    Credentials = BitwardenCredentials
    required_modules = ("bitwarden_sdk",)

    def _failure(self, what: str, exc: Exception) -> str:
        token = self.credentials.access_token.get_secret_value()
        # <version>.<id>.<client secret>:<encryption key>
        return failure(what, exc, [token, *(p for p in re.split("[.:]", token) if len(p) > 3)])

    def _client(self):
        from bitwarden_sdk import BitwardenClient, DeviceType, client_settings_from_dict

        client = BitwardenClient(
            client_settings_from_dict(
                {
                    "apiUrl": self.credentials.api_url,
                    "identityUrl": self.credentials.identity_url,
                    "deviceType": DeviceType.SDK,
                    "userAgent": "CertSilo",
                }
            )
        )
        # state_file=None: no on-disk session cache; we log in for every batch.
        try:
            client.auth().login_access_token(self.credentials.access_token.get_secret_value())
        except Exception as exc:
            raise SecretBackendError(self._failure("Bitwarden login failed", exc)) from exc
        return client

    def validate_ref(self, ref: str) -> None:
        try:
            uuid.UUID(ref)
        except ValueError:
            raise InvalidSecretRef("expected a Bitwarden secret UUID") from None

    def resolve(self, ref: str) -> str:
        return self.resolve_many({"value": ref})["value"]

    def resolve_many(self, refs):
        for ref in refs.values():
            self.validate_ref(ref)
        client = self._client()
        out = {}
        for name, ref in refs.items():
            try:
                resp = client.secrets().get(ref)
            except Exception as exc:
                what = f"Bitwarden: cannot read secret {ref}"
                raise SecretResolveError(self._failure(what, exc)) from exc
            if not resp.success or resp.data is None:
                raise SecretResolveError(f"Bitwarden: cannot read secret {ref}")
            out[name] = resp.data.value
        return out

    def health_check(self) -> None:
        self._client()
