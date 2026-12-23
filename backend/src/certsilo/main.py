import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from sqlalchemy import select

from certsilo.api import api_router
from certsilo.bootstrap import init_cipher
from certsilo.config import get_settings
from certsilo.db import SessionLocal
from certsilo.migrate import upgrade_db
from certsilo.models import User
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
    yield


app = FastAPI(title="CertSilo", version="0.1.0", lifespan=lifespan)
app.include_router(api_router)
# Must come last: the SPA is mounted at "/" and would otherwise shadow the API routes.
mount_spa(app, get_settings().static_dir)
