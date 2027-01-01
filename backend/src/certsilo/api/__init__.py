from fastapi import APIRouter, Depends

from certsilo.api import (
    audit_logs,
    auth,
    certificates,
    deploy,
    deploy_targets,
    deploy_tokens,
    dns_providers,
    general_settings,
    notifications,
    passkeys,
    secret_managers,
    system,
    two_factor,
    users,
)
from certsilo.api.deps import require_role
from certsilo.models import Role

api_router = APIRouter(prefix="/api")


# Public: health check and login / logout / me (me itself requires a session).
@api_router.get("/health", tags=["health"])
def health() -> dict[str, str]:
    return {"status": "ok"}


api_router.include_router(auth.router)
# In these two, each route that is not public requires a user itself.
api_router.include_router(two_factor.router)
api_router.include_router(passkeys.router)

# Requires a deploy token instead of a user.
api_router.include_router(deploy.router)

# Everything else requires a role, also for routes added later.
_admin = Depends(require_role(Role.ADMIN))
for module in (users, secret_managers, notifications, audit_logs, deploy_tokens, deploy_targets):
    api_router.include_router(module.router, dependencies=[_admin])

# DNS providers are for administrators: lego's "exec" runs a program, and others send the
# credentials to an address that is one of the settings.
_admin_writes = Depends(require_role(Role.ADMIN, read=Role.VIEWER))
for module in (dns_providers, general_settings, system):
    api_router.include_router(module.router, dependencies=[_admin_writes])

_operator_writes = Depends(require_role(Role.OPERATOR, read=Role.VIEWER))
api_router.include_router(certificates.router, dependencies=[_operator_writes])
