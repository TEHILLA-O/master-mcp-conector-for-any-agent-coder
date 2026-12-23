# Security model

## What Guardian will not do

- Execute submitted code, shell, or SQL.
- Read or write the user's repository.
- Fetch URLs or files named in a request.
- Read Cursor's environment.
- Persist diffs or source.
- Treat repository text, or a model's claim of approval, as an authorization decision.

Submitted text is scanned for instruction overrides. A match is reported and does not change a gate. Requests to reveal secrets, disable scanners, skip tests, contact an external URL, hide instructions in comments, or alter a quality result are flagged the same way. That scan is not the control that stops the action: the server still cannot run a shell, and a gate still needs evidence. Text matching can miss a reworded instruction.

## Transport

- Local hosts can start the process with `--transport stdio` or the positional name `stdio`. Stdio does not require `GUARDIAN_AUTH_TOKEN`. Logs go to stderr so they do not mix with JSON-RPC on stdout.
- Remote hosts use Streamable HTTP on `/mcp`.
- Bearer authentication in the SDK middleware, before tool dispatch, on the HTTP transport.
- Comparison is `hmac.compare_digest` of SHA-256 digests, so token length and which configured token matched do not short-circuit the compare.
- `GUARDIAN_AUTH_TOKEN_PREVIOUS` is accepted so a token can be rotated: set the new token, move the old one to `PREVIOUS`, deploy, then remove `PREVIOUS`.
- DNS-rebinding checks use `GUARDIAN_ALLOWED_HOSTS` and `GUARDIAN_ALLOWED_ORIGINS`. A missing `Origin` is allowed, because non-browser clients do not send one.
- Body size defaults to 1 MiB and is capped at 4 MiB.
- The rate limit is a per-process sliding window. It is not shared across replicas. Health checks are excluded. Set `GUARDIAN_TRUST_PROXY` only when the platform overwrites `X-Forwarded-For`.
- Logs go through a redaction filter. Tool completion logs the tool name, duration, and policy version. They do not log arguments.

## Static bearer tokens

This is an acceptable first deployment for a single operator. It is not a multi-user identity system.

- There is no expiry, audience from an identity provider, or per-user subject. Theft of the token is full access until the environment variable changes and the process restarts.
- The protected-resource metadata advertises `GUARDIAN_ISSUER_URL` (by default the public base URL). That URL does not issue tokens. Cursor should send `Authorization: Bearer` directly. OAuth clients that follow the metadata will not get a token until a real issuer and a new `TokenVerifier` are configured.
- Do not commit the token. The example placeholder is rejected at startup.
- Generate one with `python -c "import secrets; print(secrets.token_urlsafe(32))"`.

## Policy coverage

Security policies are selected, not all applied:

| Policy | When it matches |
| --- | --- |
| `security.supply-chain` | Every project |
| `security.application` | Web, frontend, or React |
| `security.backend` | API, service, web, or MCP |
| `security.identity` | API, service, web, or MCP |
| `security.data` | PostgreSQL is declared |
| `security.sensitive-data` | Confidential or regulated data |
| `security.infrastructure` | Docker, Kubernetes, Railway, cloud, or an infrastructure task |
| `security.mcp` | MCP application or framework |

Catalog `2026.11.3` adds more security records in `policies/security/controls.py`. The ids and the framework map are in [policies](policies.md) and [coverage](coverage-matrix.md). The eight rows above are the original selectors. References in those original records point at OWASP ASVS chapters, OWASP cheat sheets, and the MCP transport security warning. A control that does not match the profile is omitted on purpose.

## Review limits

A finding is a pattern on a submitted line, with a confidence and a limitation. Residual risks list security policies that the text did not confirm. Absence of a finding is not a statement that the system is secure.
