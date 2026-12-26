"""Errors that map to an HTTP status. Messages are safe to show to callers."""

from __future__ import annotations


class VigilError(Exception):
    status = 500
    code = "internal_error"

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


class BadRequest(VigilError):
    status, code = 400, "bad_request"


class Unauthenticated(VigilError):
    status, code = 401, "unauthenticated"


class Forbidden(VigilError):
    status, code = 403, "forbidden"


class NotFound(VigilError):
    status, code = 404, "not_found"


class Conflict(VigilError):
    status, code = 409, "conflict"


class ContentTooLarge(VigilError):
    status, code = 413, "content_too_large"


class RateLimited(VigilError):
    status, code = 429, "rate_limited"


class ProviderUnavailable(VigilError):
    status, code = 502, "provider_unavailable"


class SecurityUnavailable(VigilError):
    """A required control could not run, so the request is refused."""

    status, code = 503, "security_unavailable"
