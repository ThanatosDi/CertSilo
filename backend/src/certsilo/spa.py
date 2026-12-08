"""Serve the built Vue SPA (``frontend/dist``) from FastAPI.

Mounted at ``/`` after the API routers, so ``/api/*``, ``/docs`` and ``/openapi.json``
are matched first. Unknown paths fall back to ``index.html`` for client-side routing,
except under ``/api/`` and for paths that look like files (``*.js`` etc.), which stay 404.
"""

import os
from pathlib import Path

from fastapi import FastAPI
from starlette.exceptions import HTTPException
from starlette.responses import FileResponse, Response
from starlette.staticfiles import StaticFiles
from starlette.types import Scope

INDEX = "index.html"


class SPAStaticFiles(StaticFiles):
    async def get_response(self, path: str, scope: Scope) -> Response:
        try:
            response = await super().get_response(path, scope)
        except HTTPException as exc:
            if exc.status_code != 404 or not _spa_route(path):
                raise
            response = await super().get_response(INDEX, scope)

        if isinstance(response, FileResponse):
            if os.path.basename(response.path) == INDEX:
                # Always revalidate so a deploy picks up the new hashed asset names.
                response.headers["Cache-Control"] = "no-cache"
            elif path.replace(os.sep, "/").startswith("assets/"):
                # Vite emits content-hashed file names under assets/.
                response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
        return response


def _spa_route(path: str) -> bool:
    parts = path.replace(os.sep, "/").split("/")
    if parts[0] == "api":
        return False
    return "." not in parts[-1]


def mount_spa(app: FastAPI, static_dir: Path | None) -> bool:
    """Mount the SPA if ``static_dir`` holds a build. Returns whether it was mounted."""
    if static_dir is None or not (static_dir / INDEX).is_file():
        return False
    app.mount("/", SPAStaticFiles(directory=static_dir, html=True), name="spa")
    return True
