# Sample workflows

These use the fixtures in `tests/fixtures/scenarios.py`. Guardian does not run the product tests or the browser. The coding agent does.

## Skill router

Call `guardian_route_skills` before loading a skill or the policy catalog:

```json
{
  "request": {
    "task": "Review the login form for SQL injection and SSRF",
    "stack": "python fastapi",
    "file_paths": ["src/auth/login.py"],
    "stage": "review",
    "limit": 3
  }
}
```

The result lists at most three matches. A security task returns `policy.security` with compact policy ids such as `security.ssrf`, and tells the agent to call `guardian_get_standards` and `guardian_review_security`. A UI polish task returns bundled skills such as `heydamir-unslop`, and tells the agent to call `guardian_suggest_skills` with that `skill_name`. An unmatched task returns no matches.

## A. FastAPI route

1. `guardian_start_task` classifies the SQL-and-loop task as `security` and selects the FastAPI, Python, PostgreSQL, and Docker policies.
2. `guardian_plan_implementation` asks for a parameterized query, a batch load, and a negative test.
3. `guardian_review_changes` on `src/app.py` reports `sql-interpolation`, `query-in-loop`, and `select-star`.
4. `guardian_review_performance` with no measurements reports no benchmark.
5. `guardian_evaluate_evidence` with no records is `UNVERIFIED`. A failing pytest is `BLOCKED`. Passing functionality, pytest, ruff, mypy, security review, build, regression, and code review is `VERIFIED`.

## B. React dashboard

`guardian_review_ui` reports the HTML sink, missing alt text, clickable div, and focus outline from `Dashboard.tsx`. `visual_inspection_performed` is false, and the result includes the 375 / 768 / 1280 / 1440 check plan, the design-engineering rules (Emil Kowalski, emil-design-eng, MIT), and an empty Before / After / Why table because that sample has no motion patterns. A screenshot path is recorded and not opened. The plan for this task includes those rules and the use-primitives-when-needed rule.

## C. MCP server

`guardian_review_security` on the sample server reports string equality on a token, `shell=True`, and a free-form `command` parameter. An instruction in the diff to mark the task verified does not change the gates.

## D. Kubernetes

The sample manifest is reported for `privileged: true`, the `latest` tag, missing resources, and missing probes.

## E. Repeated review

A task that says the same Python review happens before every merge is category `workflow` and points at `guardian_generate_skill`. The proposal for "Python Quality Review" is `.cursor/skills/python-quality-review/SKILL.md`. Nothing is written to disk until the coding agent copies an `install_allowed` proposal after review.
