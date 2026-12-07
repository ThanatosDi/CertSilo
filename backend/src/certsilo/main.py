from contextlib import asynccontextmanager

from fastapi import FastAPI

from certsilo.api import api_router
from certsilo.bootstrap import init_cipher
from certsilo.config import get_settings
from certsilo.db import SessionLocal


@asynccontextmanager
async def lifespan(_app: FastAPI):
    # Fail fast: missing / wrong CERTSILO_ENCRYPTION_KEY stops startup here.
    with SessionLocal() as session:
        init_cipher(session, get_settings())
    yield


app = FastAPI(title="CertSilo", version="0.1.0", lifespan=lifespan)
app.include_router(api_router)
