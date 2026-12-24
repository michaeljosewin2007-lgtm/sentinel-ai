# The gateway together with its dashboard. docker-compose.yml builds it from the project root:
#   docker compose --profile app up -d --build

FROM node:22-slim AS dashboard
WORKDIR /src
COPY frontend/package.json frontend/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npx vite build --outDir /out/dist

FROM python:3.12-slim AS packages
COPY backend/requirements.lock /tmp/requirements.lock
# Every package must match its recorded hash. Nothing is compiled, so no build tools and no setup scripts are involved.
RUN --mount=type=cache,target=/root/.cache/pip \
    python -m venv --without-pip /opt/venv \
    && pip --disable-pip-version-check --python /opt/venv/bin/python install \
       --require-hashes --only-binary=:all: --no-compile -r /tmp/requirements.lock

FROM python:3.12-slim
LABEL org.opencontainers.image.title="Sentinel AI" \
      org.opencontainers.image.description="LLM prompt injection firewall and AI application security gateway"
ENV PATH=/opt/venv/bin:$PATH PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app/backend
COPY --from=packages /opt/venv /opt/venv
COPY --from=dashboard /out/dist /app/frontend/dist
COPY backend/sentinel ./sentinel
# The files belong to root, so the gateway cannot change its own code.
USER 10001:10001
EXPOSE 8100
HEALTHCHECK --interval=15s --timeout=4s --start-period=20s \
    CMD ["python", "-c", "import urllib.request as u; u.urlopen('http://127.0.0.1:8100/api/v1/health', timeout=3)"]
# One process on purpose: rate limits are counted in memory.
CMD ["uvicorn", "sentinel.main:app", "--host", "0.0.0.0", "--port", "8100", "--no-server-header"]
