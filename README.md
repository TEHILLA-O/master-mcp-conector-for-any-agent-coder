# Engineering Guardian OS

Engineering Guardian is an MCP server for engineering quality. A coding agent such as Cursor edits the repository and runs local tools. Guardian chooses the policies that fit the project, returns a plan and review findings, and decides readiness from evidence the agent submits.

It does not call a language model, edit files, run shell commands, or fetch URLs.

## What you can ask it

| Tool | When |
| --- | --- |
| `guardian_route_skills` | First. Returns only the 2–3 most relevant stored skills or policy groups for the task |
| `guardian_start_task` | Before a non-trivial change |
| `guardian_get_standards` | When you need the matching rules, not the whole catalog |
| `guardian_plan_implementation` | Before editing |
| `guardian_review_changes` | After you have a diff |
| `guardian_review_security` | Auth, data, injection, MCP, or deployment changes |
| `guardian_review_performance` | When you have measurements, or need to know which ones to collect |
| `guardian_review_ui` | UI work. Without screenshots it returns a verification plan |
| `guardian_plan_verification` | Before claiming tests ran |
| `guardian_evaluate_evidence` | When real check output exists |
| `guardian_generate_skill` | When a workflow is repeated and stable |
| `guardian_complete_task` | At the end, with the evidence |
| `guardian_suggest_models` | Before choosing a model. Cheapest adequate tier, no provider call |
| `guardian_suggest_skills` | After the router named a bundled skill, or to load skill text |
| `guardian_ingest_tool_output` | A tool already ran. Submit SARIF or an exit code |
| `guardian_compare_regression` | Two revisions have check results |
| `guardian_check_architecture` | Import edges are known |
| `guardian_review_compatibility` | An API or migration changed |
| `guardian_review_reliability` | Failure behavior is in scope |
| `guardian_review_design` | A UI has product context or browser evidence |
| `guardian_generate_ci` | A workflow file is wanted. Returns YAML, not a commit |
| `guardian_compare_benchmark` | Baseline and Guardian scores exist |
| `guardian_review_policies` | Constraints may disagree |
| `guardian_propose_policy_change` | A policy edit is proposed. The catalog is not applied |
| `guardian_disclose_payload` | Before sending code to a remote server |

The server registers 25 tools. Field-level contracts are in [docs/tool_contracts.md](docs/tool_contracts.md).

Readiness is `VERIFIED`, `BLOCKED`, `PARTIALLY_VERIFIED`, or `UNVERIFIED`. A written summary cannot mark a task verified.

## Skill router

`guardian_route_skills` is the front door when an agent needs a skill or a policy group. It scores the bundled skills in `src/engineering_guardian/skills/library/` and the stored policy groups. It returns at most three compact matches. It does not return skill text or the full catalog.

Scoring is deterministic. A match needs a keyword, tag, domain, name, or specific file-path hint. Stage and stack add score after that. Ties break by score, then signal count, then bundled skill before policy group, then id. `limit` defaults to 3 and is clamped to 1..3. An empty or unmatched task returns no matches and a fallback.

```json
{
  "request": {
    "task": "Polish the landing page so it stops looking AI generated",
    "stack": "react typescript",
    "file_paths": ["src/pages/Landing.tsx"],
    "stage": "implement",
    "limit": 3
  }
}
```

Call that payload on `guardian_route_skills`. Load a named bundled skill with `guardian_suggest_skills` and `skill_name`. Load a policy group with `guardian_get_standards` using the `task_category` in the match.

## Run locally

Requires Python 3.11+ and [uv](https://docs.astral.sh/uv/).

```bash
uv sync --extra dev
python -c "import secrets; print(secrets.token_urlsafe(32))"
```

Put that token in `.env` as `GUARDIAN_AUTH_TOKEN` when you use HTTP. The placeholder in `.env.example` is rejected. Then:

```bash
uv run python -m engineering_guardian
```

Local hosts can skip the token and speak stdio:

```bash
uv run python -m engineering_guardian --transport stdio
uvx engineering-guardian --transport stdio
```

- `GET http://127.0.0.1:8000/health` is public and contains no secrets.
- `POST http://127.0.0.1:8000/mcp` requires `Authorization: Bearer <token>`.

```bash
uv run ruff check src tests
uv run mypy src
uv run pytest
uv run bandit -c pyproject.toml -r src -q
```

## Connect from Cursor, Claude Code, Codex, or Windsurf

Local stdio:

- Cursor: `examples/cursor/mcp.stdio.json`
- Claude Code: `examples/claude-code/mcp.json`
- Codex: `examples/codex/config.toml`
- Windsurf: `examples/windsurf/mcp_config.json`

Local HTTP server: `examples/cursor/mcp.local.json`.

Hosted server: `examples/cursor/mcp.json`. Set `GUARDIAN_AUTH_TOKEN` in the environment the host reads, and replace the URL.

Copy `examples/cursor/engineering-guardian.mdc` into the consumer project's `.cursor/rules/` so the agent calls Guardian at the start, review, and end of a task.

The official Python MCP client was used against this server's Streamable HTTP endpoint (`initialize`, `tools/list`, `tools/call`). Cursor's own UI was not driven in this workspace.

## Deploy on Railway

`Dockerfile` and `railway.json` are in the repo. On Railway, set `GUARDIAN_AUTH_TOKEN` and generate a public domain. The server reads `PORT` and `RAILWAY_PUBLIC_DOMAIN`, and it allows Railway's health-check host. Steps are in [docs/deployment.md](docs/deployment.md). A live deploy was not run from here.

## Design

- MCP Python SDK 2.3, stdio for local hosts, Streamable HTTP with stateless JSON responses for remote hosts.
- Bearer auth is the SDK middleware on `/mcp`, not a check inside each tool. The verifier can be replaced with OAuth later. Stdio does not use that HTTP token.
- Policies are versioned records (catalog `2026.12.10`, 160 policies, package `1.4.0`) selected by stack, sensitivity, risk, and task category.
- Reviews are pattern checks on text you send. Performance numbers and screenshots are never invented.
- No database. Submitted source is not stored.

More detail: [architecture](docs/architecture.md), [security](docs/security.md), [policies](docs/policies.md), [coverage](docs/coverage-matrix.md), [assurance](docs/assurance.md), [tools](docs/tool_contracts.md), [workflows](examples/workflows.md).

## Limits

- Static bearer tokens have no expiry and no per-user identity. See [docs/security.md](docs/security.md).
- The rate limit and `/health` counters are per process.
- A finding is not a complete security audit. Missing findings do not mean the code is safe.
- UI review does not see pixels. `visual_inspection_performed` and `guardian_inspected_pixels` stay false. It does return design-engineering rules and a Before / After / Why table for patterns in the text you submitted.

## UI craft

`frontend.design-engineering` adapts Emil Kowalski's emil-design-eng skill (https://github.com/emilkowalski/skills, MIT License). The rules cover when to animate, easing, duration, press feedback, popover origin, interruptible transitions, tooltips, and reduced motion. `guardian_review_ui` includes them in the rubric, the visual plan, and `design_engineering`. Matches in the submitted text become rows in `interaction_review_markdown`.

Plans and reviews also say to use primitives when needed. When building UI or code, reach for an existing primitive that fits: an accessible UI primitive such as Radix or another headless or base component, a design-system primitive, or a language or framework built-in. Use that where a primitive fits. Where none fits, a purpose-built control is appropriate.
- A sentence that tests passed, or a hash of a log, is not a passing gate. See [assurance](docs/assurance.md).
- Skill proposals are not installed by the server. Review them first.
- OAuth metadata is advertised for a future issuer. This release does not issue tokens.

## Licence

MIT. See [LICENSE](LICENSE).
