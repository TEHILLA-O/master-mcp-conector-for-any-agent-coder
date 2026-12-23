"""Environment configuration. Business logic does not read Railway-specific APIs."""

import os
from collections.abc import Mapping
from urllib.parse import urlparse

from pydantic import AnyHttpUrl, BaseModel, ConfigDict, Field, ValidationError

_FORBIDDEN = ("replace-with", "changeme", "example", "password", "secret")
_MIN_TOKEN = 32


class ConfigurationError(ValueError):
    """The process cannot start with the supplied configuration."""


class Settings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    auth_token: str
    previous_auth_token: str = ""
    host: str
    port: int = Field(ge=1, le=65535)
    public_base_url: str
    issuer_url: str
    allowed_hosts: list[str]
    allowed_origins: list[str]
    log_level: str = "INFO"
    environment: str = "local"
    max_body_bytes: int = Field(default=1_048_576, ge=1024, le=4_194_304)
    rate_limit_requests: int = Field(default=120, ge=1, le=10_000)
    rate_limit_window_seconds: float = Field(default=60, ge=1, le=3600)
    tool_timeout_seconds: float = Field(default=5, ge=0.1, le=30)
    trust_proxy: bool = False

    @property
    def resource_url(self) -> str:
        return self.public_base_url.rstrip("/") + "/mcp"

    @property
    def secret_values(self) -> tuple[str, ...]:
        values = [self.auth_token]
        if self.previous_auth_token:
            values.append(self.previous_auth_token)
        return tuple(values)


_STDIO_INTERNAL_TOKEN = "stdio-local-internal-token-not-for-http-use"  # nosec B105


def load_settings(
    environ: Mapping[str, str] | None = None, *, require_token: bool = True
) -> Settings:
    env = environ if environ is not None else os.environ
    on_railway = _on_railway(env)
    if on_railway:
        environment = "production"
    else:
        environment = _choice(env, "GUARDIAN_ENVIRONMENT", "local", {"local", "production"})
    port = _int(env, "PORT", _int(env, "GUARDIAN_PORT", 8000))
    host = _bind_host(env, environment, on_railway)
    public = _public_url(env, port, environment, on_railway)
    issuer = env.get("GUARDIAN_ISSUER_URL", "").strip() or public
    hosts = _allowed_hosts(env, public, environment, on_railway)
    origins = _csv(env.get("GUARDIAN_ALLOWED_ORIGINS", ""))
    if not origins and environment == "local":
        origins = ["http://127.0.0.1:*", "http://localhost:*", "http://[::1]:*"]
    token = env.get("GUARDIAN_AUTH_TOKEN", "")
    previous = env.get("GUARDIAN_AUTH_TOKEN_PREVIOUS", "")
    if require_token or token:
        _require_token("GUARDIAN_AUTH_TOKEN", token)
    else:
        token = _STDIO_INTERNAL_TOKEN
    if previous:
        _require_token("GUARDIAN_AUTH_TOKEN_PREVIOUS", previous)
    if environment == "production":
        _require_production(public, host, hosts)
    try:
        AnyHttpUrl(public)
        AnyHttpUrl(issuer)
        AnyHttpUrl(public.rstrip("/") + "/mcp")
    except ValidationError as exc:
        raise ConfigurationError(
            "GUARDIAN_PUBLIC_BASE_URL or GUARDIAN_ISSUER_URL is not an HTTP URL."
        ) from exc
    try:
        return Settings(
            auth_token=token,
            previous_auth_token=previous,
            host=host,
            port=port,
            public_base_url=public,
            issuer_url=issuer,
            allowed_hosts=hosts,
            allowed_origins=origins,
            log_level=_choice(
                env,
                "GUARDIAN_LOG_LEVEL",
                "INFO",
                {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"},
            ),
            environment=environment,
            max_body_bytes=_int(env, "GUARDIAN_MAX_BODY_BYTES", 1_048_576),
            rate_limit_requests=_int(env, "GUARDIAN_RATE_LIMIT_REQUESTS", 120),
            rate_limit_window_seconds=float(env.get("GUARDIAN_RATE_LIMIT_WINDOW_SECONDS", "60")),
            tool_timeout_seconds=float(env.get("GUARDIAN_TOOL_TIMEOUT_SECONDS", "5")),
            trust_proxy=_trust_proxy(env, on_railway),
        )
    except (ValidationError, ValueError) as exc:
        raise ConfigurationError(f"Invalid configuration: {exc}") from exc


def _on_railway(env: Mapping[str, str]) -> bool:
    return bool(
        env.get("RAILWAY_PROJECT_ID", "").strip() or env.get("RAILWAY_ENVIRONMENT_ID", "").strip()
    )


def _bind_host(env: Mapping[str, str], environment: str, on_railway: bool) -> str:
    requested = (env.get("HOST") or env.get("GUARDIAN_HOST") or "").strip()
    if on_railway:
        # Railway's proxy cannot reach a loopback bind. "::" is the IPv6 opt-in.
        return "::" if requested == "::" else "0.0.0.0"
    if requested:
        return requested
    return "0.0.0.0" if environment == "production" else "127.0.0.1"


def _public_url(env: Mapping[str, str], port: int, environment: str, on_railway: bool) -> str:
    public = env.get("GUARDIAN_PUBLIC_BASE_URL", "").strip()
    if public:
        return public.rstrip("/")
    domain = _hostname(env.get("RAILWAY_PUBLIC_DOMAIN", ""))
    if domain:
        return f"https://{domain}"
    if environment == "production":
        if on_railway:
            raise ConfigurationError(
                "Generate a public domain for this Railway service, then redeploy. "
                "RAILWAY_PUBLIC_DOMAIN was empty. You can set GUARDIAN_PUBLIC_BASE_URL instead."
            )
        raise ConfigurationError("GUARDIAN_PUBLIC_BASE_URL is required in production.")
    return f"http://127.0.0.1:{port}"


def _allowed_hosts(
    env: Mapping[str, str], public: str, environment: str, on_railway: bool
) -> list[str]:
    hosts = _csv(env.get("GUARDIAN_ALLOWED_HOSTS", ""))
    if not hosts and environment == "local":
        hosts = ["127.0.0.1:*", "localhost:*", "[::1]:*"]
    hosts.extend(_host_patterns(urlparse(public).netloc))
    if on_railway:
        hosts.extend(_host_patterns("healthcheck.railway.app"))
        hosts.extend(_host_patterns(env.get("RAILWAY_PUBLIC_DOMAIN", "")))
        hosts.extend(_host_patterns(env.get("RAILWAY_PRIVATE_DOMAIN", "")))
    return _dedupe(hosts)


def _host_patterns(value: str) -> list[str]:
    host = _hostname(value)
    if not host:
        return []
    patterns = [host]
    if ":" not in host:
        patterns.append(f"{host}:*")
    return patterns


def _hostname(value: str) -> str:
    raw = value.strip()
    if not raw:
        return ""
    if "://" in raw:
        raw = urlparse(raw).netloc
    return raw.strip().strip("/")


def _dedupe(items: list[str]) -> list[str]:
    unique: list[str] = []
    for item in items:
        if item and item not in unique:
            unique.append(item)
    return unique


def _trust_proxy(env: Mapping[str, str], on_railway: bool) -> bool:
    raw = env.get("GUARDIAN_TRUST_PROXY")
    if raw is None or raw.strip() == "":
        return on_railway
    return _bool(raw)


def _require_production(public: str, host: str, hosts: list[str]) -> None:
    if not public.startswith("https://"):
        raise ConfigurationError("Production requires an https GUARDIAN_PUBLIC_BASE_URL.")
    if host not in {"0.0.0.0", "::"}:
        raise ConfigurationError("Production must bind HOST to 0.0.0.0.")
    if not hosts:
        raise ConfigurationError("Production requires GUARDIAN_ALLOWED_HOSTS.")
    if all(item.startswith(("127.0.0.1", "localhost", "[::1]")) for item in hosts):
        raise ConfigurationError("Production allowed hosts cannot be limited to localhost.")


def _require_token(name: str, value: str) -> None:
    if len(value) < _MIN_TOKEN:
        raise ConfigurationError(f"{name} must be at least {_MIN_TOKEN} characters.")
    lowered = value.casefold()
    if any(piece in lowered for piece in _FORBIDDEN):
        raise ConfigurationError(f"{name} looks like a placeholder. Generate a random token.")
    if len(set(value)) < 8:
        raise ConfigurationError(f"{name} does not look random.")


def _csv(value: str) -> list[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


def _int(env: Mapping[str, str], name: str, default: int) -> int:
    raw = env.get(name)
    if raw is None or raw == "":
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ConfigurationError(f"{name} must be an integer.") from exc


def _bool(value: str) -> bool:
    return value.strip().casefold() in {"1", "true", "yes", "on"}


def _choice(env: Mapping[str, str], name: str, default: str, allowed: set[str]) -> str:
    value = env.get(name, default).strip()
    if value not in allowed:
        raise ConfigurationError(f"{name} must be one of: {', '.join(sorted(allowed))}.")
    return value
