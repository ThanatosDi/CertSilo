from fastapi import APIRouter, Depends

from certsilo.api import (
    audit_logs,
    auth,
    certificates,
    dns_providers,
    general_settings,
    notifications,
    passkeys,
    secret_managers,
    system,
    two_factor,
)
from certsilo.api.deps import require_user

api_router = APIRouter(prefix="/api")


# Public: health check and login / logout / me (me itself requires a session).
@api_router.get("/health", tags=["health"])
def health() -> dict[str, str]:
    return {"status": "ok"}


api_router.include_router(auth.router)
# In these two, each route that is not public requires a user itself.
api_router.include_router(two_factor.router)
api_router.include_router(passkeys.router)

# Everything else requires a logged-in user.
protected = APIRouter(dependencies=[Depends(require_user)])
protected.include_router(secret_managers.router)
protected.include_router(dns_providers.router)
protected.include_router(certificates.router)
protected.include_router(notifications.router)
protected.include_router(audit_logs.router)
protected.include_router(general_settings.router)
protected.include_router(system.router)
api_router.include_router(protected)
