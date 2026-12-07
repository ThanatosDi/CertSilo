from fastapi import APIRouter

from certsilo.api import certificates, dns_providers, secret_managers

api_router = APIRouter(prefix="/api")


@api_router.get("/health", tags=["health"])
def health() -> dict[str, str]:
    return {"status": "ok"}


api_router.include_router(secret_managers.router)
api_router.include_router(dns_providers.router)
api_router.include_router(certificates.router)
