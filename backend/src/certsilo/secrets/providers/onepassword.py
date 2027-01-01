"""1Password via service account (``onepassword-sdk``, extra ``onepassword``).

The SDK is async-only; we run it with ``asyncio.run`` (called from worker / threadpool,
never from inside a running event loop).
"""

import asyncio
from collections.abc import Coroutine
from typing import Any

from pydantic import BaseModel, SecretStr

from certsilo.secrets.base import (
    ExternalSecretBackend,
    InvalidSecretRef,
    SecretBackendError,
    SecretResolveError,
    failure,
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

    def _failure(self, what: str, exc: Exception) -> str:
        token = self.credentials.service_account_token.get_secret_value()
        return failure(what, exc, [token, token.removeprefix("ops_")])

    def _run[T](self, call: Coroutine[Any, Any, T]) -> T:
        try:
            return asyncio.run(call)
        except SecretBackendError:
            raise
        except Exception as exc:  # e.g. the SDK cannot be loaded
            raise SecretBackendError(self._failure("1Password", exc)) from exc

    async def _client(self):
        from onepassword.client import Client

        try:
            return await Client.authenticate(
                auth=self.credentials.service_account_token.get_secret_value(),
                integration_name=INTEGRATION_NAME,
                integration_version=INTEGRATION_VERSION,
            )
        except Exception as exc:
            raise SecretBackendError(self._failure("1Password login failed", exc)) from exc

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
            out = {}
            for name, ref in refs.items():
                try:
                    out[name] = await client.secrets.resolve(ref)
                except Exception as exc:
                    what = f"1Password: cannot read {ref}"
                    raise SecretResolveError(self._failure(what, exc)) from exc
            return out

        return self._run(run())

    def health_check(self) -> None:
        async def run():
            client = await self._client()
            try:
                await client.vaults.list()
            except Exception as exc:
                what = "1Password: cannot list the vaults"
                raise SecretBackendError(self._failure(what, exc)) from exc

        self._run(run())
