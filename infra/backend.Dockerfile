FROM ghcr.io/astral-sh/uv:0.13.12-python3.13-trixie-slim AS build
WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev

FROM python:3.13-slim-trixie
WORKDIR /app
RUN useradd --uid 10001 --no-create-home vigil
COPY --from=build /app/.venv .venv
COPY alembic.ini ./
COPY backend backend
COPY scripts scripts
COPY datasets datasets
RUN mkdir var && chown vigil var
ENV PATH=/app/.venv/bin:$PATH PYTHONPATH=/app/backend PYTHONUNBUFFERED=1
USER vigil
EXPOSE 8410
# One worker: the rate limiter and the evaluation lock live in this process.
CMD ["sh", "-c", "alembic upgrade head && exec uvicorn app.main:create_app --factory --host 0.0.0.0 --port 8410"]
