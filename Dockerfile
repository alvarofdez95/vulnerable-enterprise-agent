# syntax=docker/dockerfile:1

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

RUN groupadd --system --gid 10001 labgroup \
    && useradd --system --uid 10001 --gid labgroup --no-create-home --shell /usr/sbin/nologin labuser

WORKDIR /app
COPY --from=builder --chown=labuser:labgroup /app/.venv /app/.venv
COPY --from=builder --chown=labuser:labgroup /app/data /app/data

ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SECURITY_MODE="vulnerable" \
    API_HOST="0.0.0.0" \
    API_PORT="8000" \
    ALLOW_REMOTE="true"

USER labuser
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)"

# Container binds 0.0.0.0:8000 internally; docker-compose restricts host ports to 127.0.0.1 only.
CMD ["vuln-agent-api", "--host", "0.0.0.0", "--port", "8000", "--allow-remote"]
