"""The FastAPI application."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError

from app import __version__
from app.api import routes
from app.api.middleware import RateLimiter, RequestMiddleware
from app.config.settings import Settings, get_settings
from app.core.container import Services, build_services
from app.core.errors import SecurityUnavailable, VigilError
from app.evaluation.service import EvaluationService
from app.observability.logs import configure_logging

log = logging.getLogger(__name__)


def _error(request: Request, status: int, code: str, message: str, **extra: object) -> JSONResponse:
    request_id = getattr(request.state, "request_id", "")
    body = {"code": code, "message": message, "request_id": request_id, **extra}
    return JSONResponse({"error": body}, status_code=status)


def create_app(settings: Settings | None = None, services: Services | None = None) -> FastAPI:
    settings = settings or get_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        configure_logging(settings.log_level)
        app.state.services = services or build_services(settings)
        built: Services = app.state.services
        app.state.evaluation = EvaluationService(built.db, settings, built.scorers, built.ner)
        if settings.uses_dev_secret:
            log.warning("using_the_development_secret")
        try:
            app.state.services.audit.purge_expired_events()
            app.state.services.vault.purge_expired()
        except (SQLAlchemyError, VigilError):
            # The database may still be starting. Requests fail closed until it is back.
            log.error("startup_cleanup_failed")
        yield
        app.state.services.db.engine.dispose()

    app = FastAPI(
        title="VigilPrompt",
        version=__version__,
        summary="Security gateway and runtime protection for LLM applications and agents",
        lifespan=lifespan,
    )
    app.state.limiter = RateLimiter(settings.rate_limit_per_minute)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_methods=["GET", "POST"],
        allow_headers=["Authorization", "Content-Type", "X-Correlation-ID"],
        expose_headers=["X-Request-ID"],
    )
    app.add_middleware(RequestMiddleware, max_body_bytes=settings.max_body_bytes)

    @app.exception_handler(VigilError)
    async def known(request: Request, error: VigilError) -> JSONResponse:
        return _error(request, error.status, error.code, error.message)

    @app.exception_handler(SQLAlchemyError)
    async def database(request: Request, error: SQLAlchemyError) -> JSONResponse:
        log.error("database_error", extra={"error": type(error).__name__})
        unavailable = SecurityUnavailable("The database is unavailable")
        return _error(request, unavailable.status, unavailable.code, unavailable.message)

    @app.exception_handler(RequestValidationError)
    async def invalid(request: Request, error: RequestValidationError) -> JSONResponse:
        # The default body repeats the input, which may hold sensitive text.
        fields = [
            {"field": ".".join(str(part) for part in item["loc"]), "message": item["msg"]}
            for item in error.errors()
        ]
        return _error(request, 422, "invalid_request", "The request is invalid", fields=fields)

    @app.exception_handler(Exception)
    async def unexpected(request: Request, error: Exception) -> JSONResponse:
        log.error("unhandled_error", extra={"error": type(error).__name__})
        return _error(request, 500, "internal_error", "Something went wrong")

    for router in (routes.public, routes.gateway, routes.security, routes.admin):
        app.include_router(router)
    return app
