# syntax=docker/dockerfile:1

ARG APP_VERSION=0.1.0

FROM python:3.12-slim AS builder

COPY --from=ghcr.io/astral-sh/uv:0.12 /uv /uvx /bin/

WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy

COPY pyproject.toml uv.lock README.md ./
RUN uv sync --locked --no-dev --no-install-project

COPY src ./src
COPY data ./data
RUN uv sync --locked --no-dev --no-editable


FROM python:3.12-slim AS runtime

ARG APP_VERSION=0.1.0
LABEL org.opencontainers.image.title="vulnerable-enterprise-agent" \
      org.opencontainers.image.version="${APP_VERSION}"

RUN groupadd --system --gid 10001 labgroup \
    && useradd --system --uid 10001 --gid labgroup --no-create-home --shell /usr/sbin/nologin labuser

WORKDIR /app
COPY --from=builder --chown=labuser:labgroup /app/.venv /app/.venv
COPY --from=builder --chown=labuser:labgroup /app/data /app/data
RUN mkdir -p /data/history && chown labuser:labgroup /data/history

# Safe-by-default container settings: hardened mode, loopback only, no remote binding.
# docker-compose.yml explicitly overrides API_HOST/ALLOW_REMOTE/LAB_ADMIN_TOKEN while publishing
# ports strictly on 127.0.0.1 on the host.
ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SECURITY_MODE="hardened" \
    API_HOST="127.0.0.1" \
    API_PORT="8000" \
    ALLOW_REMOTE="false"

USER labuser
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import os, urllib.request; port = os.environ.get('API_PORT', '8000'); urllib.request.urlopen(f'http://127.0.0.1:{port}/health', timeout=3)"

CMD ["vuln-agent-api"]
