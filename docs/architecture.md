# Architecture

Engineering Guardian is a stateless MCP server. The coding agent reasons about the repository and edits it. Guardian selects policy, returns structured guidance, and scores evidence that the agent submits.

## Decisions

- **SDK.** `mcp` 2.3.0 (`MCPServer`). Local hosts use `MCPServer.run(transport="stdio")`. Remote hosts use Streamable HTTP. Transport options for HTTP are passed to `streamable_http_app()`, not the constructor. SSE is not used.
- **Protocol.** SDK 2.3 speaks the 2026-07-28 revision and still answers a 2025-era `initialize`. The server is configured with `stateless_http=True` and `json_response=True`, so a request does not depend on a worker-local session. This was exercised with the official Python Streamable HTTP client. A live Cursor desktop session was not run in this environment.
- **Auth boundary.** `TokenVerifier` plus `AuthSettings` installs the SDK bearer middleware on `/mcp`. `/health` is a custom route, which the SDK leaves public. A static bearer token is the first verifier. Replacing it with JWT or introspection does not require tool changes. `validate_token_resource` is on, and the static verifier sets `AccessToken.resource` to the MCP URL.
- **No database.** Project context arrives on each call. Source and diffs are not stored.
- **Policy data, not prompts.** Policies are versioned Python records (`2026.12.10`). Selection is an intersection of language, framework, application type, deployment, category, sensitivity, and risk. `selector_mode="any"` is used where a control applies to more than one of those dimensions. The catalog is not returned whole. Conflicts are reported. A call does not rewrite a policy. The framework map is [coverage](coverage-matrix.md).
- **Skill router.** `guardian_route_skills` scores bundled skills and policy groups with deterministic keyword, tag, domain, path, stage, and stack matching. It returns only the top 1–3 compact matches. It does not dump the library or call a language model.
- **Evidence is classified.** A tool exit code or SARIF result is a deterministic record. A sentence from the agent is an assertion. A hash does not prove a command ran. Details are in [assurance](assurance.md).
- **Reviews are heuristic.** Pattern checks run on the submitted text. They cite a file and line. They do not open the workspace, and they do not claim a clean scan is a proof of safety.
- **Measurements and screenshots.** Performance numbers are accepted only when the caller supplies them. Screenshot fields are references. `visual_inspection_performed` stays false.
- **Hosting.** Railway is configuration and a Dockerfile. The application reads `PORT`, `HOST`, and `GUARDIAN_*`. It does not import a Railway SDK.

## Components

| Area | Module | Depends on |
| --- | --- | --- |
| Transport | `mcp/server.py`, `app.py` | Service, settings |
| Auth | `auth/verifier.py` | Settings only |
| Policy | `policies/` | Models |
| Planning and reviews | `orchestration/`, `analyzers/` | Policy registry |
| Gates | `verification/` | Evidence models |
| Skills | `skills/generator.py`, `skills/library_catalog.py`, `skills/router.py` | Redaction, bundled library |
| HTTP limits and logs | `observability/` | Settings |

Tool functions validate arguments and call `GuardianService`. They do not contain policy text.

## Request path

1. The HTTP middleware rate-limits `/mcp` and writes a JSON log line without the body.
2. The SDK checks `Host`, `Origin`, body size, and the bearer token before a tool runs.
3. The tool runs the service in a worker thread with a timeout.
4. The response is a versioned Pydantic model. Findings are ordered by severity, then id.

`/health` skips the rate limit and the bearer check. It reports the service version, policy version, and in-process request counters. It does not report configuration secrets.
