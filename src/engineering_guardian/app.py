"""ASGI application. Hosting details stay here, out of the engineering services."""

import argparse
import logging
import os
import sys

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


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="engineering-guardian")
    parser.add_argument(
        "transport_name",
        nargs="?",
        choices=("stdio", "http", "streamable-http"),
        default=None,
        help="Optional positional transport. `stdio` starts a local host process.",
    )
    parser.add_argument(
        "--transport",
        choices=("stdio", "http", "streamable-http"),
        default=None,
        help="stdio for a local host process, http for Streamable HTTP with a bearer token.",
    )
    return parser.parse_args(argv)


def _transport(cli_value: str | None) -> str:
    raw = (cli_value or os.environ.get("GUARDIAN_TRANSPORT", "http")).strip().casefold()
    if raw in {"http", "streamable-http", "streamable_http"}:
        return "http"
    if raw == "stdio":
        return "stdio"
    raise SystemExit(f"Unknown transport {raw!r}. Use stdio or http.")


def run_stdio(settings: Settings | None = None) -> None:
    resolved = settings or load_settings(require_token=False)
    configure_logging(resolved.log_level, Redactor(resolved.secret_values), stream=sys.stderr)
    logger.info(
        "server_starting transport=stdio policy_version=%s",
        POLICY_VERSION,
    )
    server = build_mcp_server(resolved, Metrics(), authenticate=False)
    server.run(transport="stdio")


def main(argv: list[str] | None = None) -> None:
    args = _parse_args(argv)
    transport = _transport(args.transport or args.transport_name)
    if transport == "stdio":
        run_stdio()
        return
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
