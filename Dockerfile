# Build context: repo root. One image serves the Vue SPA and the API (FastAPI),
# and the same container also runs the Celery worker and beat (certsilo.serve).

# ---- frontend build ----
# Its output is the same for every architecture, so it runs on the one of the build machine.
FROM --platform=$BUILDPLATFORM node:24-slim AS web
RUN corepack enable
WORKDIR /app
COPY frontend/package.json frontend/pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile
COPY frontend/ .
RUN pnpm build

# ---- lego binary (checksum-verified) ----
# Only downloads, for TARGETARCH.
FROM --platform=$BUILDPLATFORM debian:bookworm-slim AS lego
ARG LEGO_VERSION=5.10.3
ARG TARGETARCH
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /tmp/lego
RUN set -eux; \
    f="lego_v${LEGO_VERSION}_linux_${TARGETARCH}.tar.gz"; \
    base="https://github.com/go-acme/lego/releases/download/v${LEGO_VERSION}"; \
    curl -fsSLO "$base/$f"; \
    curl -fsSLO "$base/lego_${LEGO_VERSION}_checksums.txt"; \
    grep " $f\$" "lego_${LEGO_VERSION}_checksums.txt" | sha256sum -c -; \
    tar -xzf "$f" lego; \
    install -m 0755 lego /usr/local/bin/lego

# ---- version number ----
FROM --platform=$BUILDPLATFORM debian:bookworm-slim AS version
RUN apt-get update && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*
# Set for releases; otherwise derived from the git repository, if there is one.
ARG CERTSILO_VERSION=
RUN --mount=type=bind,target=/repo \
    cd /repo && echo "${CERTSILO_VERSION:-$(sh scripts/version.sh)}" > /VERSION

# ---- app ----
FROM python:3.13-slim
COPY --from=ghcr.io/astral-sh/uv:0.13.6 /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PROJECT_ENVIRONMENT=/opt/venv \
    PATH="/opt/venv/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    CERTSILO_STATIC_DIR=/app/static
WORKDIR /app
COPY backend/pyproject.toml backend/uv.lock ./
RUN uv sync --frozen --no-dev --all-extras --no-install-project
COPY backend/ .
RUN uv sync --frozen --no-dev --all-extras
COPY --from=lego /usr/local/bin/lego /usr/local/bin/lego
COPY --from=web /app/dist /app/static
# Proton Pass CLI is not bundled: mount a Linux pass-cli build and point
# CERTSILO_PROTON_PASS_BIN at it (default /usr/local/bin/pass-cli).

RUN useradd --system --uid 10001 certsilo \
    && mkdir -p /data/lego /data/proton-pass \
    && chown -R certsilo /data \
    && chmod 0700 /data/lego /data/proton-pass
# Last, because it changes with every commit.
COPY --from=version /VERSION /app/VERSION
USER certsilo
EXPOSE 8000
# Behind a TLS-terminating proxy, set CERTSILO_FORWARDED_ALLOW_IPS to its address.
# (extra arguments of certsilo.serve are passed to uvicorn).
CMD ["python", "-m", "certsilo.serve"]
