import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse
from sqlalchemy import select

from certsilo.api import api_router
from certsilo.auth import AuthBusyError, dummy_hash
from certsilo.bootstrap import init_cipher
from certsilo.config import get_settings
from certsilo.db import SessionLocal
from certsilo.issued import record_missing_fingerprints
from certsilo.lego.runner import protect_directory
from certsilo.migrate import upgrade_db
from certsilo.models import User
from certsilo.security import SecurityMiddleware
from certsilo.spa import mount_spa

logger = logging.getLogger("uvicorn.error")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    settings = get_settings()
    # Schema first: init_cipher reads system_settings.
    upgrade_db(settings.database_url)
    # Fail fast: missing / wrong CERTSILO_ENCRYPTION_KEY stops startup here.
    with SessionLocal() as session:
        init_cipher(session, settings)
        if session.scalar(select(User.id).limit(1)) is None:
            logger.warning(
                "No users yet. Create one with: certsilo user create <username> "
                "(Docker: docker compose exec certsilo certsilo user create <username>)"
            )
    dummy_hash()
    protect_directory(settings)
    with SessionLocal() as session:
        record_missing_fingerprints(session, settings)
    if settings.cookie_secure and not settings.forwarded_allow_ips:
        logger.warning(
            "CERTSILO_FORWARDED_ALLOW_IPS is not set. Behind a TLS reverse proxy, all users then "
            "share the proxy's IP address in the login throttling and the audit log. "
            "Set it to the address of the proxy."
        )
    yield


app = FastAPI(
    title="CertSilo",
    version="0.1.0",
    lifespan=lifespan,
    # None also turns off /docs and /redoc.
    openapi_url="/openapi.json" if get_settings().enable_docs else None,
)
app.add_middleware(SecurityMiddleware, settings=get_settings())
app.include_router(api_router)


@app.exception_handler(AuthBusyError)
def auth_busy(_request: Request, _exc: AuthBusyError) -> JSONResponse:
    return JSONResponse(
        {"detail": "too many logins at the same time, try again"},
        status.HTTP_503_SERVICE_UNAVAILABLE,
    )


# Must come last: the SPA is mounted at "/" and would otherwise shadow the API routes.
mount_spa(app, get_settings().static_dir)
