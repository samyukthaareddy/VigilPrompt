"""Shared request dependencies: services, identity and role checks."""

from __future__ import annotations

from collections.abc import Callable
from typing import Annotated, cast

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.api.middleware import RateLimiter
from app.audit.service import RequestContext
from app.core.container import Services
from app.core.errors import Forbidden, Unauthenticated
from app.core.types import Principal
from app.evaluation.service import EvaluationService

_bearer = HTTPBearer(auto_error=False, description="A VigilPrompt API key")


def get_services(request: Request) -> Services:
    return cast(Services, request.app.state.services)


def get_evaluation(request: Request) -> EvaluationService:
    return cast(EvaluationService, request.app.state.evaluation)


def get_context(request: Request) -> RequestContext:
    return RequestContext(
        request_id=request.state.request_id, correlation_id=request.state.correlation_id
    )


def get_principal(
    request: Request,
    services: Annotated[Services, Depends(get_services)],
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
) -> Principal:
    limiter = cast(RateLimiter, request.app.state.limiter)
    try:
        principal = services.auth.authenticate(credentials.credentials if credentials else None)
    except Unauthenticated:
        limiter.check(f"address:{request.client.host if request.client else 'unknown'}")
        raise
    limiter.check(f"user:{principal.tenant_id}:{principal.user_id}")
    return principal


def require(*roles: str) -> Callable[[Principal], Principal]:
    def check(principal: Annotated[Principal, Depends(get_principal)]) -> Principal:
        if not principal.has_role(*roles):
            raise Forbidden("Your role does not allow this")
        return principal

    return check


ServicesDep = Annotated[Services, Depends(get_services)]
EvaluationDep = Annotated[EvaluationService, Depends(get_evaluation)]
ContextDep = Annotated[RequestContext, Depends(get_context)]
PrincipalDep = Annotated[Principal, Depends(get_principal)]
AnalystDep = Annotated[Principal, Depends(require("admin", "analyst"))]
AdminDep = Annotated[Principal, Depends(require("admin"))]
