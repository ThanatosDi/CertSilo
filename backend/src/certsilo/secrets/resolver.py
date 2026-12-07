"""Turn stored DNS provider fields into plain env vars for lego (worker side only)."""

import json

from certsilo.crypto import Cipher, context_for
from certsilo.models import DnsProvider, SecretManager
from certsilo.secrets import fernet
from certsilo.secrets.base import ExternalSecretBackend, SecretBackendError
from certsilo.secrets.registry import build_backend

DNS_TABLE = "dns_providers"
SM_TABLE = "secret_managers"


def encrypt_credentials(cipher: Cipher, manager_id: object, credentials: dict) -> str:
    return cipher.encrypt(json.dumps(credentials), context_for(SM_TABLE, manager_id, "credentials"))


def decrypt_credentials(cipher: Cipher, manager: SecretManager) -> dict:
    return json.loads(
        cipher.decrypt(
            manager.credentials_ciphertext, context_for(SM_TABLE, manager.id, "credentials")
        )
    )


def backend_for(cipher: Cipher, manager: SecretManager) -> ExternalSecretBackend:
    if not manager.enabled:
        raise SecretBackendError(f"secret manager {manager.name!r} is disabled")
    return build_backend(manager.type, decrypt_credentials(cipher, manager))


def resolve_dns_env(cipher: Cipher, provider: DnsProvider) -> dict[str, str]:
    if provider.secret_manager is None:
        return {
            env: fernet.decrypt_field(cipher, DNS_TABLE, provider.id, env, stored)
            for env, stored in provider.fields.items()
        }
    backend = backend_for(cipher, provider.secret_manager)
    return backend.resolve_many({env: stored["ref"] for env, stored in provider.fields.items()})
