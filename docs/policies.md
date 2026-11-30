# Policies

Catalog version: `2026.11.2`. Contract version: `1.0`. The previous catalog is `2026.11.1`.

`guardian_get_standards` returns the records whose selectors match the request. Empty selector lists mean "no constraint". `selector_mode` is `all` unless a record says `any`.

Summary detail returns id, summary, when it applies, and up to six mandatory rules. `detail=full` adds recommended practice, anti-patterns, verification, evidence, and references.

## Families

| Family | Ids |
| --- | --- |
| General | `general.quality`, `general.testing`, `general.api` |
| Security | `security.supply-chain`, `security.application`, `security.backend`, `security.identity`, `security.data`, `security.sensitive-data`, `security.infrastructure`, `security.mcp` |
| Backend | `backend.python`, `backend.fastapi`, `backend.typescript`, `backend.javascript` |
| Frontend | `frontend.react`, `frontend.ui`, `frontend.design-engineering` |
| Performance | `performance.backend`, `performance.api`, `performance.frontend` |
| Infrastructure | `infrastructure.docker`, `infrastructure.kubernetes`, `infrastructure.postgresql` |
| Reliability | `reliability.operations` |
| Evolution | `evolution.api`, `evolution.data` |
| Architecture | `architecture.boundaries` |
| Design | `frontend.design` |
| Privacy | `privacy.transmission` |

Unknown languages or frameworks produce a note and the general records. They do not silently inherit a stack policy.

Field performance goals used as targets, and only against a supplied measurement, are LCP <= 2.5s, INP <= 200ms, and CLS <= 0.1. They are labeled `web.dev field goal`. Guardian does not measure them.

Quality gates and the risk at which they are required are implemented in `verification/gates.py`. A gate that does not apply is `NOT_APPLICABLE` and does not affect readiness. Readiness is `VERIFIED` only when every required, applicable gate is `PASS`. A failing security gate is not cancelled by a passing UI or coverage gate.

Catalog `2026.11.2` adds `frontend.design-engineering`. Those rules adapt Emil Kowalski's emil-design-eng skill (https://github.com/emilkowalski/skills, MIT License): purposeful motion, strong ease-out, no `transition: all`, no entrance from `scale(0)`, press feedback, trigger-origin popovers, and `prefers-reduced-motion`. `guardian_review_ui` returns the rules and a Before / After / Why table for matches in the submitted text. `guardian_plan_implementation` returns them for UI and frontend implementation plans.

`general.quality`, `frontend.react`, `frontend.ui`, `frontend.design`, and `frontend.design-engineering` include "use primitives when needed". When building UI or code, use an existing primitive that fits: an accessible UI primitive such as Radix or another headless or base component, a design-system primitive, or a language or framework built-in. Apply that where a primitive fits. A purpose-built control is appropriate where none fits. Every implementation plan includes this rule. `guardian_review_changes` and `guardian_review_ui` repeat it.

From catalog `2026.11.1`, HIGH and CRITICAL work also requires `evidence_integrity`. Security and MCP work at HIGH, and every CRITICAL task, also requires `no_new_critical_vulnerabilities`. The other new gates apply only when the task declares that concern: regressions for a bugfix, architecture when a constraint starts with `architecture:`, API and migration compatibility for those categories, reliability for CRITICAL or Kubernetes, privacy for confidential data, visual verification for UI, and policy consistency when the project sent constraints.

A passing sentence, a file hash, or a self-named `evidence_integrity` record does not satisfy `evidence_integrity`. CRITICAL passing records need an attestation that starts with `ci:`. Limitations are in [assurance](assurance.md).
