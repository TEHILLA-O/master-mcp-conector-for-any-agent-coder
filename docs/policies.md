# Policies

Catalog version: `2026.12.9`. Package version: `1.4.0`. Contract version: `1.0`. The previous catalog is `2026.12.8`. Rollback target for the catalog is `2026.12.8`.

`guardian_get_standards` returns the records whose selectors match the request. Empty selector lists mean "no constraint". `selector_mode` is `all` unless a record says `any`.

`ApplicationType` includes `web`, `api`, `service`, `frontend`, `mcp`, `library`, `cli`, `infrastructure`, `documentation`, `chat`, `agent`, `rag`, `voice`, `realtime`, and `static`. A task description can add those capabilities, so "Build a customer support chatbot" on a `web` profile still matches chat, agent, and RAG policies.

Compliance records are selected when the task category is `compliance`. A plain React feature does not receive the full compliance set.

Review findings carry `policy_id` and `policy_ids` for the catalog records the scanner enforces.

Summary detail returns id, summary, when it applies, and up to six mandatory rules. `detail=full` adds recommended practice, anti-patterns, verification, evidence, and references.

## Families

| Family | Ids |
| --- | --- |
| General | `general.quality`, `general.testing`, `general.api`, `general.model-cost-authorization`, `general.bundled-skills`, `general.code-slop-cleanup`, `general.requirements-questions`, `general.verify-like-a-user` |
| Security | `security.supply-chain`, `security.application`, `security.backend`, `security.identity`, `security.data`, `security.sensitive-data`, `security.infrastructure`, `security.mcp`, plus the resource, abuse, and gap records in `policies/security/controls.py` |
| Backend | `backend.python`, `backend.fastapi`, `backend.typescript`, `backend.javascript`, plus the loop and exhaustion records in `policies/backend/stacks.py` |
| Frontend | `frontend.react`, `frontend.ui`, `frontend.design-engineering`, `frontend.visual-craft-and-antipatterns`, `frontend.ui-support-patterns`, `frontend.ui-slop-workflow` |
| Performance | `performance.backend`, `performance.api`, `performance.frontend`, `performance.homepage-post-pagination` |
| Infrastructure | `infrastructure.docker`, `infrastructure.kubernetes`, `infrastructure.postgresql`, `infrastructure.autoscaling-cost-cap`, `infrastructure.public-object-storage`, `infrastructure.iam-least-privilege` |
| Reliability | `reliability.operations`, `reliability.model-grounding` |
| Evolution | `evolution.api`, `evolution.data` |
| Architecture | `architecture.boundaries`, `architecture.structural-slop-review` |
| Design | `frontend.design` |
| Privacy | `privacy.transmission` |
| Compliance | The consumer-protection records in `policies/compliance/consumer.py` |

## Review areas

`policies/areas.py` groups every record into one of four areas without changing selection: security (the security family plus `backend.race-and-toctou`, `infrastructure.public-object-storage`, and `infrastructure.iam-least-privilege`), legal (compliance and privacy), ui (frontend and design), and engineering (everything else). `group_by_area` returns the ids per area.

Catalog `2026.12.3` adds fourteen security records and one UI record. Every new security record, and the six it strengthens, ends its summary with "Warning if not followed for production apps", opens its mandatory list with that phrase, and has a recommended line that starts with "Secure coding pattern:". Overlapping records name each other in a "Related:" line instead of being merged. `frontend.ui-support-patterns` lists twenty recommended UX patterns. They are best practice, not failing checks.

Catalog `2026.12.4` adds the launch cost and launch safety rules from an Instagram reel by Omer | AI & Startups (@omerkhaaan), 14 December 2026, https://www.instagram.com/reel/Dg75BdYoAUQ/. Two records are new: `infrastructure.spend-caps-and-rate-limits` (spend caps and rate limits, because a budget alert does not stop spend) and `compliance.text-message-consent` (consent before texting). Three existing records are strengthened in place, with their original rules kept: `security.open-database` (row level security on every table a client can query), `frontend.ui` (alt text on every image, alongside the existing keyboard rule), and `backend.circular-trigger-protection` (no self triggering functions). Each cites the reel in its references. The reel's figures and claims are the creator's and are not verified here.

Catalog `2026.12.5` adds the pre launch checks from an Instagram reel by Bloopy and AI (@bloopyai), 3 December 2026, https://www.instagram.com/reel/DgfuEejyaTn/. Three records are new: `compliance.self-hosted-fonts` (host fonts yourself), `compliance.session-recording-input-masking` (analytics must not record what people type), and `compliance.user-upload-copyright-agent` (copyright reports and a designated agent for user uploads). Three existing records are strengthened in place, with their original rules kept: `compliance.childrens-data` (ask for age on signup), `compliance.price-transparency` (say it renews, and how often, next to the buy button), and `compliance.marketing-unsubscribe` (unsubscribe and a real postal address in launch and waitlist emails). Each cites the reel in its references. The reel's figures and claims are the creator's and are not verified here.

Catalog `2026.12.6` adds the vulnerability checks from an Instagram reel by Ryan Naghibzadeh - App Marketing & Growth (@ryannaghib), 24 November 2026, https://www.instagram.com/reel/DgHE7O6Omft/. Two records are new: `security.refund-revokes-entitlement` (a refund removes the paid access) and `compliance.upload-location-metadata` (strip location metadata from uploaded photos). Ten records are strengthened in place: `security.account-enumeration`, `security.direct-view-access-control`, `security.client-trusted-pricing`, `security.account-takeover`, `security.vector-store-isolation`, `compliance.promised-deletion`, `security.email-sender-authentication`, `security.source-map-exposure`, `general.api`, and `infrastructure.public-object-storage`. The mapping is in [coverage](coverage-matrix.md).

Catalog `2026.12.7` adds five anti-slop records from The Coding Sloth YouTube video AI Skills That ACTUALLY Stop The Slop, 4 December 2026, https://youtu.be/e4fd9cG3N2Q/. Five records are new: `general.code-slop-cleanup` (review finished changes for useless comments, unnecessary tests, and lazy any types), `architecture.structural-slop-review` (tangled code and over-fragmented tiny modules, reported before any structural change), `general.requirements-questions` (interview the owner when a request is ambiguous, with a recommended default on each question), `general.verify-like-a-user` (do not accept a done or tests-pass claim alone), and `frontend.ui-slop-workflow` (the three-step UI polish order; recommended severity). Each cites the video and names related existing policies on a Related line. The mapping is in [coverage](coverage-matrix.md).

Catalog `2026.12.8` strengthens the ten pre launch legal and compliance checks from Murphmaxxing (@murphmaxxing), 10 ways your vibecoded app is getting sued, https://www.murphmaxxing.com/vault/10-ways-to-get-your-app-sued. No new policy id was added, because each check already had a record. Nine compliance records are strengthened in place, with their original rules kept: `compliance.privacy-policy-present` (a real, reachable privacy policy linked from the app, footer, and signup), `compliance.privacy-collection-disclosure` (forms, auth, analytics, and database models match the policy), `compliance.ai-processing-disclosure` (LLM or AI SDK use is stated), `compliance.subprocessor-disclosure` (analytics, AI providers, payments, email, storage, and auth are named), `compliance.promised-deletion` (S3, R2, Supabase, GCS, or Blob objects are purged, not only soft-deleted), `compliance.authentic-testimonials` (placeholder, fabricated, or AI-generated reviews, logos, and star ratings), `compliance.cancel-parity` (self-serve click-to-cancel with no support-only trap), `compliance.trial-renewal-notice` (pre-charge reminder and billing disclosure), and `compliance.crisis-signposting` (crisis detection and a helpline or escalation response). `infrastructure.public-object-storage` is strengthened so private user-upload buckets are not public-read or anonymously listable. Each cites the checklist and names UK GDPR, GDPR, ICO, DMCC Act, FTC, or CCPA/CPRA context as an engineering check, not a legal conclusion. The mapping is in [coverage](coverage-matrix.md).

Catalog `2026.12.9` adds the twenty-point pre launch legal, privacy, consumer protection, and accessibility checklist. Six records are new, because those topics had no dedicated policy: `compliance.cookie-policy-present` (a cookie policy that names each cookie or tracker and its purpose), `compliance.data-minimization` (forms, schemas, analytics, and APIs collect only needed data), `compliance.no-dark-patterns` (no deceptive cancellation, trick opt-outs, confirmshaming, or hidden toggles), `compliance.substantiated-claims` (marketing, performance, financial, legal, or health claims need a source), `compliance.business-details-present` (legal entity name, address, and support email in the footer or legal pages), and `compliance.licensed-media` (commercial licences and required attribution for stock photos, illustrations, icons, fonts, and media). Eleven existing records are strengthened in place, with their original rules kept: `compliance.privacy-policy-present`, `compliance.checkout-terms`, `compliance.cookie-consent`, `compliance.unticked-consent`, `compliance.subprocessor-disclosure`, `compliance.price-transparency`, `compliance.authentic-testimonials`, `compliance.childrens-data`, `compliance.marketing-unsubscribe`, `compliance.data-subject-requests`, and `frontend.ui`. The mapping is in [coverage](coverage-matrix.md). These remain engineering checks, not legal conclusions.

Unknown languages or frameworks produce a note and the general records. They do not silently inherit a stack policy.

Field performance goals used as targets, and only against a supplied measurement, are LCP <= 2.5s, INP <= 200ms, and CLS <= 0.1. They are labeled `web.dev field goal`. Guardian does not measure them.

Quality gates and the risk at which they are required are implemented in `verification/gates.py`. A gate that does not apply is `NOT_APPLICABLE` and does not affect readiness. Readiness is `VERIFIED` only when every required, applicable gate is `PASS`. A failing security gate is not cancelled by a passing UI or coverage gate.

Catalog `2026.11.2` adds `frontend.design-engineering`. Those rules adapt Emil Kowalski's emil-design-eng skill (https://github.com/emilkowalski/skills, MIT License): purposeful motion, strong ease-out, no `transition: all`, no entrance from `scale(0)`, press feedback, trigger-origin popovers, and `prefers-reduced-motion`. `guardian_review_ui` returns the rules and a Before / After / Why table for matches in the submitted text. `guardian_plan_implementation` returns them for UI and frontend implementation plans.

`guardian_route_skills` is the front door for choosing a bundled skill or a policy group. It returns at most three compact matches. `general.bundled-skills` tells the agent to call that router first, then load only the named skill with `guardian_suggest_skills`.

`general.quality`, `frontend.react`, `frontend.ui`, `frontend.design`, and `frontend.design-engineering` include "use primitives when needed". When building UI or code, use an existing primitive that fits: an accessible UI primitive such as Radix or another headless or base component, a design-system primitive, or a language or framework built-in. Apply that where a primitive fits. A purpose-built control is appropriate where none fits. Every implementation plan includes this rule. `guardian_review_changes` and `guardian_review_ui` repeat it.

From catalog `2026.11.1`, HIGH and CRITICAL work also requires `evidence_integrity`. Security and MCP work at HIGH, and every CRITICAL task, also requires `no_new_critical_vulnerabilities`. The other new gates apply only when the task declares that concern: regressions for a bugfix, architecture when a constraint starts with `architecture:`, API and migration compatibility for those categories, reliability for CRITICAL or Kubernetes, privacy for confidential data, visual verification for UI, and policy consistency when the project sent constraints.

A passing sentence, a file hash, or a self-named `evidence_integrity` record does not satisfy `evidence_integrity`. CRITICAL passing records need an attestation that starts with `ci:`. Limitations are in [assurance](assurance.md).

Catalog `2026.11.3` adds seventy policies and does not change the text of the thirty that were already there. The new records cover model-tier authorization (`general.model-cost-authorization`), resource and abuse caps, the gaps in [coverage](coverage-matrix.md), and consumer-protection checks in `policies/compliance/consumer.py`. `guardian_suggest_models` reads a local relative catalog and recommends the cheapest adequate tier. It does not call a provider. A premium tier in that result sets `requires_authorization`. The caller chooses.

Ids and the framework map are in [coverage](coverage-matrix.md). Rollback target for the catalog is `2026.11.2`.
