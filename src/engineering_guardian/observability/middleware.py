"""Request limits and safe access logs around the ASGI app."""

import hashlib
import json
import logging
import re
import time
from collections import deque

from starlette.datastructures import Headers
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from engineering_guardian.config import Settings
from engineering_guardian.observability.metrics import Metrics
from engineering_guardian.policies.version import POLICY_VERSION

logger = logging.getLogger("engineering_guardian.http")
_REQUEST_ID = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_IP = re.compile(r"^[0-9a-fA-F:.]{1,64}$")


class SlidingWindowLimiter:
    def __init__(self, limit: int, window_seconds: float, max_keys: int = 5000) -> None:
        self._limit = limit
        self._window = window_seconds
        self._max_keys = max_keys
        self._hits: dict[str, deque[float]] = {}

    def allow(self, key: str, now: float) -> bool:
        hits = self._hits.setdefault(key, deque())
        cutoff = now - self._window
        while hits and hits[0] < cutoff:
            hits.popleft()
        if len(hits) >= self._limit:
            return False
        hits.append(now)
        if len(self._hits) > self._max_keys:
            stale = [item for item, queue in self._hits.items() if not queue]
            for item in stale:
                self._hits.pop(item, None)
        return True


class GuardianHTTPMiddleware:
    """Rate limit and log. Lifespan is forwarded so the MCP session manager can start."""

    def __init__(self, app: ASGIApp, settings: Settings, metrics: Metrics) -> None:
        self.app = app
        self._settings = settings
        self._metrics = metrics
        self._limiter = SlidingWindowLimiter(
            settings.rate_limit_requests, settings.rate_limit_window_seconds
        )

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "")
        started = time.perf_counter()
        status = 500

        async def capture(message: Message) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = int(message["status"])
            await send(message)

        if path != "/health" and not self._limiter.allow(
            _client_key(scope, self._settings.trust_proxy), time.monotonic()
        ):
            await _json(
                send, 429, {"error": "rate_limited", "error_description": "Too many requests"}
            )
            self._metrics.record((time.perf_counter() - started) * 1000, error=True)
            return
        try:
            await self.app(scope, receive, capture)
        except Exception:
            self._metrics.record((time.perf_counter() - started) * 1000, error=True)
            logger.error(
                "request_failed method=%s path=%s request_id=%s error_category=unhandled policy_version=%s",
                scope.get("method", ""),
                path,
                _request_id(scope),
                POLICY_VERSION,
            )
            raise
        duration_ms = (time.perf_counter() - started) * 1000
        error = status >= 400
        self._metrics.record(duration_ms, error=error, payload_bytes=_content_length(scope))
        if path != "/health":
            logger.info(
                "request_completed method=%s path=%s status=%s duration_ms=%.2f request_id=%s error_category=%s policy_version=%s",
                scope.get("method", ""),
                path,
                status,
                duration_ms,
                _request_id(scope),
                _category(status),
                POLICY_VERSION,
            )


def _content_length(scope: Scope) -> int:
    raw = Headers(scope=scope).get("content-length", "")
    if raw.isdigit():
        return int(raw)
    return 0


def _request_id(scope: Scope) -> str:
    headers = Headers(scope=scope)
    supplied = headers.get("x-request-id", "")
    if _REQUEST_ID.fullmatch(supplied):
        return supplied
    return "-"


def _client_key(scope: Scope, trust_proxy: bool) -> str:
    headers = Headers(scope=scope)
    authorization = headers.get("authorization", "")
    material = authorization or _client_ip(scope, headers, trust_proxy)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _client_ip(scope: Scope, headers: Headers, trust_proxy: bool) -> str:
    if trust_proxy:
        forwarded = headers.get("x-forwarded-for", "").split(",", 1)[0].strip()
        if _IP.fullmatch(forwarded):
            return forwarded
    client = scope.get("client")
    if isinstance(client, tuple) and client:
        return str(client[0])
    return "unknown"


def _category(status: int) -> str:
    if status < 400:
        return "ok"
    if status in {401, 403}:
        return "auth"
    if status == 413:
        return "payload"
    if status == 429:
        return "rate_limit"
    if status >= 500:
        return "server"
    return "client"


async def _json(send: Send, status: int, body: dict[str, str]) -> None:
    payload = json.dumps(body).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(payload)).encode("ascii")),
                (b"cache-control", b"no-store"),
            ],
        }
    )
    await send({"type": "http.response.body", "body": payload})
