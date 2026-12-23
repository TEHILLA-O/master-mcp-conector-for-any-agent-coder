# Deployment

## Local

```bash
uv sync --extra dev
# HTTP still needs a token:
# copy .env.example to .env and set GUARDIAN_AUTH_TOKEN
uv run python -m engineering_guardian
```

Stdio, for Cursor, Claude Code, Codex, or Windsurf on the same machine, does not need a bearer token:

```bash
uv run python -m engineering_guardian --transport stdio
uvx engineering-guardian --transport stdio
```

The HTTP process binds `127.0.0.1` and `PORT` (default 8000) unless `HOST` is set. Check `GET /health`. The MCP endpoint is `POST /mcp` and requires `Authorization: Bearer`.

```bash
uv run ruff check src tests
uv run ruff format --check src tests
uv run mypy src
uv run pytest
uv run bandit -c pyproject.toml -r src -q
```

## Railway

`Dockerfile` and `railway.json` are the deploy config. The health check path is `/health`. A live deploy was not run from this workspace.

1. Create a Railway project from this GitHub repo. The service uses the Dockerfile.
2. In the service variables, set `GUARDIAN_AUTH_TOKEN` to a random token of at least 32 characters. Do not paste a placeholder.
3. Open Networking and generate a public domain. Railway then sets `RAILWAY_PUBLIC_DOMAIN`. Redeploy if the domain was added after the first boot.
4. Wait until the deployment is healthy. `GET https://<domain>/health` returns `status: ok` and does not contain the token. `POST https://<domain>/mcp` without a bearer token returns 401.

When `RAILWAY_PROJECT_ID` is present the process runs in production mode. It listens on `0.0.0.0` and Railway's `PORT`, builds `https://$RAILWAY_PUBLIC_DOMAIN` as the MCP resource, and allows that host, the private domain, and `healthcheck.railway.app`. Railway sends the health check with that host name. A loopback bind or a missing public domain stops the process before it can pass the check.

Set `GUARDIAN_PUBLIC_BASE_URL` and add the name to `GUARDIAN_ALLOWED_HOSTS` when clients use a custom domain instead of the generated one. Set `GUARDIAN_ALLOWED_ORIGINS` only for browser callers. Cursor's HTTP client does not send an Origin.

The image runs as uid 10001. Dependencies come from `uv.lock`. The rate limit and `/health` counters are per process.

The rate limit and the metrics on `/health` are per process. They reset on restart and are not shared by multiple replicas.

## Cursor

Use `examples/cursor/mcp.json` for the hosted URL, `examples/cursor/mcp.local.json` for a local HTTP server, or `examples/cursor/mcp.stdio.json` for local stdio. Put the token in the environment Cursor interpolates as `${env:GUARDIAN_AUTH_TOKEN}` when using HTTP.

Copy `examples/cursor/engineering-guardian.mdc` to the consumer project's `.cursor/rules/` if you want the agent to call Guardian at the start, review, and completion of a task.

Cursor's Streamable HTTP client was not driven from the Cursor UI here. The official Python client completed `initialize`, `tools/list`, and `tools/call` against the local server.

## Claude Code, Codex, and Windsurf

- Claude Code: `examples/claude-code/mcp.json`
- Codex: `examples/codex/config.toml`
- Windsurf: `examples/windsurf/mcp_config.json`

Those examples start a local stdio process with `uvx engineering-guardian --transport stdio`. From a checkout, use `uv run python -m engineering_guardian --transport stdio` instead.
