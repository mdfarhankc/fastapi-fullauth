# Build from the repository root, because the example installs the library from source:
#   docker build -f examples/fullstack/Dockerfile .

FROM node:24-alpine AS frontend
WORKDIR /frontend
COPY examples/fullstack/frontend/package.json examples/fullstack/frontend/package-lock.json ./
RUN npm ci --no-fund --no-audit
COPY examples/fullstack/frontend/ ./
RUN npm run build

FROM python:3.14-slim AS backend
COPY --from=ghcr.io/astral-sh/uv:0.11 /uv /bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/opt/venv
WORKDIR /repo
COPY pyproject.toml README.md LICENSE ./
COPY fastapi_fullauth/ fastapi_fullauth/
COPY examples/fullstack/backend/pyproject.toml examples/fullstack/backend/uv.lock examples/fullstack/backend/
WORKDIR /repo/examples/fullstack/backend
RUN uv sync --locked --no-dev --no-editable

FROM python:3.14-slim
RUN useradd --system --uid 10001 app
WORKDIR /srv
ENV PATH=/opt/venv/bin:$PATH PYTHONUNBUFFERED=1 APP_STATIC_DIR=/srv/static
COPY --from=backend /opt/venv /opt/venv
COPY examples/fullstack/backend/alembic.ini ./
COPY examples/fullstack/backend/migrations/ migrations/
COPY examples/fullstack/backend/app/ app/
COPY --from=frontend /frontend/dist static/
USER app
EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=3s --start-period=15s \
    CMD ["python", "-c", "import urllib.request as r; r.urlopen('http://127.0.0.1:8000/api/health', timeout=2)"]
CMD ["uvicorn", "app.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]
