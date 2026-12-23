"""1Password via service account (``onepassword-sdk``, extra ``onepassword``).

The SDK is async-only; we run it with ``asyncio.run`` (called from worker / threadpool,
never from inside a running event loop).
"""

import asyncio

from pydantic import BaseModel, SecretStr

from certsilo.secrets.base import (
    ExternalSecretBackend,
    InvalidSecretRef,
    SecretBackendError,
    SecretResolveError,
)
from certsilo.secrets.registry import register

INTEGRATION_NAME = "CertSilo"
INTEGRATION_VERSION = "0.1.0"


class OnePasswordCredentials(BaseModel):
    service_account_token: SecretStr
    """1Password service account token (ops_...). Grant read access to the needed vaults."""


@register
class OnePasswordBackend(ExternalSecretBackend):
    type = "onepassword"
    display_name = "1Password"
    distribution = "onepassword-sdk"
    ref_example = "op://Infra/Cloudflare/credential"
    Credentials = OnePasswordCredentials
    required_modules = ("onepassword",)

    async def _client(self):
        from onepassword.client import Client

        return await Client.authenticate(
            auth=self.credentials.service_account_token.get_secret_value(),
            integration_name=INTEGRATION_NAME,
            integration_version=INTEGRATION_VERSION,
        )

    def validate_ref(self, ref: str) -> None:
        # op://vault/item/[section/]field
        if not ref.startswith("op://") or len(ref[5:].split("/")) not in (3, 4):
            raise InvalidSecretRef(f"expected format {self.ref_example}")

    def resolve(self, ref: str) -> str:
        return self.resolve_many({"value": ref})["value"]

    def resolve_many(self, refs):
        for ref in refs.values():
            self.validate_ref(ref)

        async def run():
            client = await self._client()
            return {name: await client.secrets.resolve(ref) for name, ref in refs.items()}

        try:
            return asyncio.run(run())
        except SecretBackendError:
            raise
        except Exception as exc:
            raise SecretResolveError(f"1Password: {type(exc).__name__}: {exc}") from exc

    def health_check(self) -> None:
        async def run():
            client = await self._client()
            await client.vaults.list()

        try:
            asyncio.run(run())
        except Exception as exc:
            raise SecretBackendError(f"1Password: {type(exc).__name__}: {exc}") from exc
