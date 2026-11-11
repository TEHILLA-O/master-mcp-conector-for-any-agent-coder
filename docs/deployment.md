# Deployment

## Local

```bash
uv sync --extra dev
# copy .env.example to .env and set GUARDIAN_AUTH_TOKEN
uv run python -m engineering_guardian
```

The process binds `127.0.0.1` and `PORT` (default 8000) unless `HOST` is set. Check `GET /health`. The MCP endpoint is `POST /mcp` and requires `Authorization: Bearer`.

```bash
uv run ruff check src tests
uv run ruff format --check src tests
uv run mypy src
uv run pytest
uv run bandit -c pyproject.toml -r src -q
```

## Railway

This repository includes a Dockerfile and `railway.json`. A deployment was not executed from this workspace.

1. Create a Railway service from this repo. Railway detects `Dockerfile`.
2. Set variables:
   - `GUARDIAN_ENVIRONMENT=production`
   - `GUARDIAN_AUTH_TOKEN` to a random token of at least 32 characters
   - `GUARDIAN_PUBLIC_BASE_URL=https://<your-domain>`
   - `GUARDIAN_ALLOWED_HOSTS=<your-domain>,<your-domain>:*`
   - `GUARDIAN_ALLOWED_ORIGINS` to the browser origins you intend to allow, if any
   - `GUARDIAN_TRUST_PROXY=true`
3. Generate a public domain. The health check path is `/health`.
4. Confirm `GET /health` returns `status: ok` and does not contain the token.
5. Confirm `POST /mcp` without a token returns 401.

The container listens on `0.0.0.0` and Python reads Railway's `PORT`. The image runs as uid 10001. Production startup rejects an `http://` public URL and a localhost-only host allowlist.

The rate limit and the metrics on `/health` are per process. They reset on restart and are not shared by multiple replicas.

## Cursor

Use `examples/cursor/mcp.json` for the hosted URL, or `examples/cursor/mcp.local.json` for a server on your machine. Put the token in the environment Cursor interpolates as `${env:GUARDIAN_AUTH_TOKEN}`.

Copy `examples/cursor/engineering-guardian.mdc` to the consumer project's `.cursor/rules/` if you want the agent to call Guardian at the start, review, and completion of a task.

Cursor's Streamable HTTP client was not driven from the Cursor UI here. The official Python client completed `initialize`, `tools/list`, and `tools/call` against the local server.
