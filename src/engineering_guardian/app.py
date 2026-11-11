"""ASGI application. Hosting details stay here, out of the engineering services."""

import logging

import uvicorn

from engineering_guardian.config import Settings, load_settings
from engineering_guardian.mcp.server import build_mcp_server, streamable_app
from engineering_guardian.observability.logging import configure_logging
from engineering_guardian.observability.metrics import Metrics
from engineering_guardian.observability.middleware import GuardianHTTPMiddleware
from engineering_guardian.policies.version import POLICY_VERSION
from engineering_guardian.reporting.redaction import Redactor

logger = logging.getLogger("engineering_guardian")


def create_app(settings: Settings | None = None) -> GuardianHTTPMiddleware:
    resolved = settings or load_settings()
    metrics = Metrics()
    server = build_mcp_server(resolved, metrics)
    return GuardianHTTPMiddleware(streamable_app(server, resolved), resolved, metrics)


def main() -> None:
    settings = load_settings()
    configure_logging(settings.log_level, Redactor(settings.secret_values))
    logger.info(
        "server_starting environment=%s host=%s port=%s policy_version=%s",
        settings.environment,
        settings.host,
        settings.port,
        POLICY_VERSION,
    )
    uvicorn.run(
        create_app(settings),
        host=settings.host,
        port=settings.port,
        log_level=settings.log_level.lower(),
        access_log=False,
        proxy_headers=settings.trust_proxy,
        forwarded_allow_ips="*" if settings.trust_proxy else "127.0.0.1",
    )
