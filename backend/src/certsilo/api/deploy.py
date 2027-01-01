"""Hosts download their certificate here. The only route that returns a private key.

Not for browsers: only an ``Authorization: Bearer`` header is accepted, never the session cookie.
"""

import logging
from typing import Annotated, NoReturn

from fastapi import APIRouter, Header, HTTPException, Request, Response, status

from certsilo import deploy_tokens
from certsilo.api.deps import SessionDep, SettingsDep, client_ip

log = logging.getLogger(__name__)
router = APIRouter(prefix="/deploy", tags=["deploy"])

NOT_HTTPS = (
    "HTTPS is required. If the request did use HTTPS, set CERTSILO_FORWARDED_ALLOW_IPS to the "
    "address of the reverse proxy"
)


def _unauthorized(message: str) -> NoReturn:
    raise HTTPException(
        status.HTTP_401_UNAUTHORIZED, message, headers={"WWW-Authenticate": "Bearer"}
    )


@router.get(
    "/certificate",
    response_class=Response,
    responses={
        200: {"content": {"application/x-pem-file": {}}, "description": "Chain and private key"},
        304: {"description": "The host already uses the current certificate"},
        401: {"description": "Missing, unknown, revoked or expired token"},
        403: {"description": "Not HTTPS, or the address of the host is not allowed"},
        409: {"description": "There is no issued certificate"},
        503: {"description": "The files are being replaced; try again"},
    },
)
def download_certificate(
    request: Request,
    session: SessionDep,
    settings: SettingsDep,
    authorization: Annotated[str | None, Header()] = None,
    if_none_match: Annotated[str | None, Header()] = None,
):
    """The certificate of the token: its chain, followed by the private key, as PEM.

    ``If-None-Match`` must have the SHA-256 fingerprint of the certificate that the host really
    uses, not of the last download: CertSilo notices with it that a certificate was not applied.
    """
    if settings.cookie_secure and request.url.scheme != "https":
        raise HTTPException(status.HTTP_403_FORBIDDEN, NOT_HTTPS)
    scheme, _, value = (authorization or "").partition(" ")
    token = deploy_tokens.find(session, value.strip()) if scheme.lower() == "bearer" else None
    if token is None:
        # Not in the audit log, which anyone could fill this way. Tokens cannot be guessed.
        _unauthorized("missing or unknown token")

    ip = client_ip(request)
    if reason := deploy_tokens.refusal(token, ip):
        deploy_tokens.record_refusal(session, token, ip, reason)
        if reason == "address not allowed":
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"token refused: {reason}")
        _unauthorized(f"token refused: {reason}")

    reported = deploy_tokens.parse_if_none_match(if_none_match)
    deploy_tokens.record_seen(session, token, reported)
    cert = token.certificate
    try:
        bundle = deploy_tokens.load_bundle(session, settings, cert)
    except deploy_tokens.NotIssuedError:
        raise HTTPException(status.HTTP_409_CONFLICT, "there is no issued certificate") from None
    except deploy_tokens.FilesNotReadyError:
        log.warning("the files of certificate %r cannot be read or do not match", cert.name)
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "the certificate files are being replaced; try again",
            headers={"Retry-After": "60"},
        ) from None

    headers = {"ETag": f'"{bundle.fingerprint}"', "Cache-Control": "no-store, private"}
    if reported == bundle.fingerprint:
        return Response(status_code=status.HTTP_304_NOT_MODIFIED, headers=headers)
    deploy_tokens.auditor(session, token, ip).record(
        deploy_tokens.DOWNLOAD_ACTION,
        target_type=deploy_tokens.TARGET,
        target_id=token.id,
        detail={"certificate": cert.name, "fingerprint": bundle.fingerprint},
    )
    session.commit()
    return Response(bundle.pem, media_type="application/x-pem-file", headers=headers)
