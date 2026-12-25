"""Google Cloud Secret Manager (``google-cloud-secret-manager``, extra ``gcp``)."""

import json
import re

from pydantic import BaseModel, SecretStr

from certsilo.secrets.base import (
    SEE_LOG,
    ExternalSecretBackend,
    InvalidSecretRef,
    SecretBackendError,
    SecretResolveError,
    log_failure,
)
from certsilo.secrets.registry import register

_REF = re.compile(r"^projects/[^/]+/secrets/[^/]+/versions/[^/]+$")


class GcpCredentials(BaseModel):
    service_account_json: SecretStr
    """Service account key JSON. Needs roles/secretmanager.secretAccessor."""


@register
class GcpSecretManagerBackend(ExternalSecretBackend):
    type = "gcp_secret_manager"
    display_name = "Google Cloud Secret Manager"
    distribution = "google-cloud-secret-manager"
    ref_example = "projects/my-project/secrets/cloudflare-token/versions/latest"
    Credentials = GcpCredentials
    required_modules = ("google.cloud.secretmanager",)
    health_check_connects = False

    def _failure(self, what: str, exc: Exception) -> str:
        """Only the type for the user; the reason goes to the log, without the key."""
        key = self.credentials.service_account_json.get_secret_value()
        private_key = str(json.loads(key).get("private_key", ""))
        log_failure(
            what, f"{type(exc).__name__}: {exc}", [key, private_key, *private_key.split("\n")]
        )
        return f"{what}: {type(exc).__name__} {SEE_LOG}"

    def _client(self):
        from google.cloud import secretmanager

        try:
            info = json.loads(self.credentials.service_account_json.get_secret_value())
        except json.JSONDecodeError as exc:
            raise SecretBackendError("service account JSON is not valid JSON") from exc
        if not isinstance(info, dict):
            raise SecretBackendError("service account JSON is not a JSON object")
        try:
            return secretmanager.SecretManagerServiceClient.from_service_account_info(info)
        except Exception as exc:
            what = "not a valid service account key"
            raise SecretBackendError(self._failure(what, exc)) from exc

    def validate_ref(self, ref: str) -> None:
        if not _REF.match(ref):
            raise InvalidSecretRef(f"expected format {self.ref_example}")

    def resolve(self, ref: str) -> str:
        return self.resolve_many({"value": ref})["value"]

    def resolve_many(self, refs):
        client = self._client()
        out = {}
        for name, ref in refs.items():
            self.validate_ref(ref)
            try:
                data = client.access_secret_version(name=ref).payload.data
            except Exception as exc:
                raise SecretResolveError(self._failure(f"GCP: cannot access {ref}", exc)) from exc
            try:
                out[name] = data.decode()
            except UnicodeDecodeError:
                raise SecretResolveError(f"GCP: {ref} is not UTF-8 text") from None
        return out

    def health_check(self) -> None:
        # Building the client validates the key; listing needs extra permissions we don't
        # want to require, so a real check happens when the first ref is resolved.
        self._client()
