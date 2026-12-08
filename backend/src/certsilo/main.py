from contextlib import asynccontextmanager

from fastapi import FastAPI

from certsilo.api import api_router
from certsilo.bootstrap import init_cipher
from certsilo.config import get_settings
from certsilo.db import SessionLocal
from certsilo.migrate import upgrade_db
from certsilo.spa import mount_spa


@asynccontextmanager
async def lifespan(_app: FastAPI):
    settings = get_settings()
    # Schema first: init_cipher reads system_settings.
    upgrade_db(settings.database_url)
    # Fail fast: missing / wrong CERTSILO_ENCRYPTION_KEY stops startup here.
    with SessionLocal() as session:
        init_cipher(session, settings)
    yield


app = FastAPI(title="CertSilo", version="0.1.0", lifespan=lifespan)
app.include_router(api_router)
# Must come last: the SPA is mounted at "/" and would otherwise shadow the API routes.
mount_spa(app, get_settings().static_dir)
