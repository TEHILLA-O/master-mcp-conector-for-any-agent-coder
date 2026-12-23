# Assurance limits

These are the boundaries of catalog `2026.11.3`. They are part of the result, not an apology for a missing check.

## Evidence

Guardian classifies a record. It does not re-run the command.

- `DETERMINISTIC` findings come from a rule on submitted text or from a SARIF result that was in the document.
- `AI_ASSISTED` and `UNVERIFIED_SUSPICION` are not defects. A claimed origin of `DETERMINISTIC` is lowered when no tool output supports it.
- `TRUSTED_CI_EVIDENCE` requires an attestation starting with `ci:`, a revision, a tool name, and an exit code. Setting the trust field to that value does not grant it.
- `LOCALLY_REPORTED_EVIDENCE` needs an environment, a timestamp, and an evidence reference, and it cannot be a sentence such as "all tests pass".
- A digest shows two copies match. It does not show that a test ran.
- CRITICAL work does not accept local reports as `evidence_integrity`. This server does not verify a CI signature. The `ci:` prefix is a marker the caller supplies. A deployment that needs a signed attestation has to check that signature outside this process.
- SARIF suppressions are not applied. An invocation with `executionSuccessful: false` contributes no results.
- Two records that disagree, or records from different revisions, make the affected gates `INCONCLUSIVE`.

## Tools that were not run

The verification plan names ruff, mypy, bandit, pip-audit, pytest, coverage, eslint, tsc, vitest, npm audit, Playwright, terraform validate, kubectl dry-run, and a secret scan only when the stack makes them relevant. None are installed by the plan. A missing binary is `NOT_RUN`. Semgrep, CodeQL, and Trivy are not bundled. Semgrep appears in a generated workflow only when SARIF upload was requested, and a missing binary fails that step rather than counting as a clean scan.

## Instructions in the repository

Matches for secret disclosure, disabling a scanner, skipping tests, `curl` or `wget` of an http(s) URL, hidden HTML instructions, and requests to force a pass are flagged and not followed. Rewording defeats the matcher. The enforcement is that the server has no shell and that gates ignore the prose.

## Gates

A required gate with no record is `NOT_RUN`. `NOT_APPLICABLE` is not a pass. UI quality and coverage do not offset a failed security gate.

New gates stay inapplicable until the task is in scope. A security fix at HIGH does not demand an architecture rule or a migration plan. A library does not receive circuit breakers. A Kubernetes service does.

## CI, benchmarks, and policy changes

The generated workflow is text. It uses `contents: read`, adds `security-events: write` only for SARIF upload, and references no secrets. It does not use `pull_request_target`. Job names become required only after branch protection is configured in the repository.

Python steps assume `uv` and a `src` tree. Node steps assume `npm run lint` and `npm test`. Change those paths to the project. The performance step is a placeholder and records nothing.

The benchmark suite lists ten task ids and does not execute them. Fewer than five paired tasks is described as a small sample. No percentage and no p-value are produced. A proposal records the change and stays `applied: false`. The running catalog is not edited. The previous catalog version is `2026.11.2`.

## Privacy and cost

Disclosure returns field names, byte counts, and blocked paths. It does not return file bodies. `.env`, key files, and secret-shaped assignments block upload. Regulated projects are marked local-only. This process has no database and does not log request bodies. Pattern detection misses credentials that do not look like the known shapes.

Responses stay on the matched policies and the submitted diff. Required security and correctness checks are not removed to shorten a response. Latency percentiles on `/health` are in-process and reset on restart.

## What this release did not do

No Railway deploy was repeated for 1.4.0. No Cursor desktop session was driven. No scanner was executed against a third-party repository. The acceptance tests feed fixture SARIF, fixture snapshots, and fixture edges through the same functions the tools call. Catalog rollback for this package is `2026.12.8`.
