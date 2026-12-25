"""A software WebAuthn authenticator: answers the options of the API like a browser would."""

import hashlib
import json
import os
import struct

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from webauthn.helpers import bytes_to_base64url as b64

UP, UV, AT = 0x01, 0x04, 0x40  # user present, user verified, attested credential data


class Authenticator:
    def __init__(self, origin: str, *, verifies_user: bool = True, counter: bool = False):
        self.origin = origin
        self.verifies_user = verifies_user
        self.counter = 1 if counter else 0
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.credential_id = os.urandom(32)
        self.user_handle = ""

    def _client_data(self, kind: str, options: dict) -> bytes:
        data = {"type": kind, "challenge": options["challenge"], "origin": self.origin}
        return json.dumps(data).encode()

    def _auth_data(self, rp_id: str, extra: bytes = b"", flags: int = 0) -> bytes:
        flags |= UP | (UV if self.verifies_user else 0)
        rp_hash = hashlib.sha256(rp_id.encode()).digest()
        return rp_hash + struct.pack(">BI", flags, self.counter) + extra

    def _credential(self, response: dict) -> dict:
        raw_id = b64(self.credential_id)
        return {
            "id": raw_id,
            "rawId": raw_id,
            "type": "public-key",
            "clientExtensionResults": {},
            "response": response,
        }

    def create(self, options: dict) -> dict:
        self.user_handle = options["user"]["id"]
        point = self.key.public_key().public_numbers()
        x, y = (n.to_bytes(32, "big") for n in (point.x, point.y))
        cose = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: x, -3: y})
        attested = bytes(16) + struct.pack(">H", len(self.credential_id)) + self.credential_id
        auth_data = self._auth_data(options["rp"]["id"], attested + cose, AT)
        attestation = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth_data})
        client_data = self._client_data("webauthn.create", options)
        return self._credential(
            {"clientDataJSON": b64(client_data), "attestationObject": b64(attestation)}
        )

    def get(self, options: dict) -> dict:
        self.counter += 1 if self.counter else 0
        client_data = self._client_data("webauthn.get", options)
        auth_data = self._auth_data(options["rpId"])
        signed = auth_data + hashlib.sha256(client_data).digest()
        return self._credential(
            {
                "clientDataJSON": b64(client_data),
                "authenticatorData": b64(auth_data),
                "signature": b64(self.key.sign(signed, ec.ECDSA(hashes.SHA256()))),
                "userHandle": self.user_handle,
            }
        )
