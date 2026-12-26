"""Request ids, a body size limit, security headers, request logs and a rate limiter."""

from __future__ import annotations

import json
import logging
import re
import threading
import time
import uuid
from collections import deque

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.core.errors import ContentTooLarge, RateLimited
from app.observability.logs import request_id

log = logging.getLogger("app.request")

_CORRELATION = re.compile(rb"^[A-Za-z0-9._-]{1,64}$")
_HEADERS = [
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (b"cache-control", b"no-store"),
]
_CSP = (b"content-security-policy", b"default-src 'none'; frame-ancestors 'none'")


class RequestMiddleware:
    def __init__(self, app: ASGIApp, max_body_bytes: int) -> None:
        self._app = app
        self._max = max_body_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return
        rid = uuid.uuid4().hex
        headers = dict(scope["headers"])
        given = headers.get(b"x-correlation-id", b"")
        correlation = given.decode() if _CORRELATION.match(given) else rid
        scope.setdefault("state", {}).update(request_id=rid, correlation_id=correlation)
        token = request_id.set(rid)
        started, status, size = time.perf_counter(), 500, 0

        async def reply(message: Message) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
                message["headers"] = [
                    *message.get("headers", []),
                    *_HEADERS,
                    # The interactive docs load scripts, so they are exempt.
                    *([] if scope["path"] in ("/docs", "/redoc") else [_CSP]),
                    (b"x-request-id", rid.encode()),
                    (b"x-correlation-id", correlation.encode()),
                ]
            await send(message)

        async def limited() -> Message:
            nonlocal size
            message = await receive()
            size += len(message.get("body", b""))
            if size > self._max:
                raise ContentTooLarge("The request body is too large")
            return message

        try:
            length = headers.get(b"content-length", b"0")
            if not length.isdigit() or int(length) > self._max:
                await _refuse(reply, rid)
            else:
                await self._app(scope, limited, reply)
        finally:
            log.info(
                "request",
                extra={
                    "method": scope["method"],
                    "path": scope["path"],
                    "status": status,
                    "duration_ms": round((time.perf_counter() - started) * 1000, 1),
                },
            )
            request_id.reset(token)


async def _refuse(send: Send, rid: str) -> None:
    error = {
        "code": ContentTooLarge.code,
        "message": "The request body is too large",
        "request_id": rid,
    }
    await send(
        {
            "type": "http.response.start",
            "status": ContentTooLarge.status,
            "headers": [(b"content-type", b"application/json")],
        }
    )
    await send({"type": "http.response.body", "body": json.dumps({"error": error}).encode()})


class RateLimiter:
    """A sliding one-minute window per caller, held in memory.

    It covers a single process. Several workers would each allow the full limit.
    """

    def __init__(self, per_minute: int) -> None:
        self._limit = per_minute
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def check(self, key: str) -> None:
        moment = time.monotonic()
        with self._lock:
            if len(self._hits) > 10_000:
                self._hits = {k: v for k, v in self._hits.items() if v and v[-1] > moment - 60}
            hits = self._hits.setdefault(key, deque())
            while hits and hits[0] <= moment - 60:
                hits.popleft()
            if len(hits) >= self._limit:
                raise RateLimited("Too many requests. Try again in a minute.")
            hits.append(moment)
