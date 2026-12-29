# Changelog

## 1.4.0

Package `1.4.0`. Policy catalog remains `2026.12.10`. Contract `1.0` is unchanged.

- Review findings now carry `policy_id` and `policy_ids`. Deterministic scanners cover secure random tokens, hardcoded and unquoted secrets, CSRF, prototype pollution, source-map exposure, SSRF, Google Fonts CDN links, prechecked consent, and missing session cookie flags.
- `ApplicationType` accepts `chat`, `agent`, `rag`, `voice`, `realtime`, and `static`. A customer-support chatbot on a `web` profile matches prompt-injection, greeting-flood, agent-call-loop, and RAG reindex policies.
- Compliance policies are scoped to the `compliance` category, so a plain React feature is not given the full compliance set.
- Classification and skill routing use word boundaries, recognise compliance, API, architecture, migration, and reliability tasks, and send login, auth, token, CSP, prototype pollution, spend caps, GPS stripping, self-hosted fonts, GraphQL depth, race conditions, `Math.random`, source maps, Terraform IAM, CI pipelines, open redirects, and webhook signatures to the matching policy groups.
- Local hosts can start `--transport stdio` without a bearer token. Streamable HTTP still requires the token. Examples cover Cursor, Claude Code, Codex, and Windsurf.
- `general.api` and `general.testing` use family `general`.

## Unreleased

Policy catalog `2026.12.10`, 160 policies (was 157). Contract `1.0` is unchanged. No policy id was removed.

- Three new records for vibe-coded app security gaps: `security.seeded-admin-accounts` (delete leftover test, seed, or default admin accounts before launch), `security.coupon-redemption-abuse` (atomic coupon redemption, per-user and per-order caps, stacking and race protection), and `security.otp-brute-force-protection` (attempt caps, exponential backoff or lockout, and a short TTL on 6-digit OTP and login codes).
- Three existing records strengthened in place, with their original rules kept: `security.identity` (secret API keys stay on the server; a key that appeared in client code is revoked and replaced), `security.webhook-signatures` (after a signed payment webhook, confirm payment status with the gateway before marking an order Paid or triggering fulfilment), and `security.client-trusted-pricing` (the same gateway status check before fulfilment).
- Checks already fully covered were not duplicated: client-trusted prices and negative quantities (`security.client-trusted-pricing`), self-assigned roles (`security.mass-assignment`), human approval before destructive agent actions (`security.excessive-agency`), row level security and closed anonymous database access (`security.open-database`), prompt injection against mutating or financial actions (`security.prompt-injection` and `security.excessive-agency`), and IDOR (`security.backend` and `security.direct-view-access-control`).
- `guardian_route_skills` security keywords now include seeded admin, test admin, coupon reuse, promo code, otp brute, login code, and exposed api key.
- Tests for the new and strengthened records are in `tests/unit/test_vibe_coded_security_checks_2026_12_10.py`.

Policy catalog `2026.12.9`, 157 policies (was 151). Contract `1.0` is unchanged. No policy id was removed.

- Six new records for pre launch legal, privacy, consumer protection, and accessibility gaps: `compliance.cookie-policy-present` (cookie policy names each cookie or tracker and its purpose), `compliance.data-minimization` (forms, schemas, analytics, and APIs collect only needed data), `compliance.no-dark-patterns` (no deceptive cancellation, trick opt-outs, confirmshaming, or hidden toggles), `compliance.substantiated-claims` (marketing, performance, financial, legal, or health claims need a source), `compliance.business-details-present` (legal entity name, address, and support email), and `compliance.licensed-media` (commercial licences and required attribution for stock photos, illustrations, icons, fonts, and media).
- Eleven existing records strengthened in place, with their original rules kept: `compliance.privacy-policy-present` (privacy policy linked before data collection, clear and accurate), `compliance.checkout-terms` (terms of service at signup and checkout; refund, cancellation, and cooling-off terms before purchase), `compliance.cookie-consent` (real opt-in; reject as easy as accept), `compliance.unticked-consent` (marketing, terms, and data-use boxes never pre-checked), `compliance.subprocessor-disclosure` (inventory scripts, pixels, analytics, and SDKs, and gate them on consent), `compliance.price-transparency` (upfront total, taxes, fees, and renewal rate before checkout), `compliance.authentic-testimonials` (no fake trust badges or synthetic social proof), `compliance.childrens-data` (verifiable parental consent when a minor may use the app), `compliance.marketing-unsubscribe` (one-click unsubscribe and preference management), `compliance.data-subject-requests` (self-service account and data deletion plus a GDPR or CCPA erasure path), and `frontend.ui` (meaningful alt text, WCAG AA contrast ratios, Tab and Shift+Tab, Escape, and no keyboard traps).
- `guardian_route_skills` compliance keywords now include cookie policy, terms of service, refund policy, dark pattern, data minimization, business details, stock image, licensed media, data deletion, COPPA, cooling-off, hidden fees, and unsubscribe link. Frontend keywords now include color contrast and colour contrast.
- Tests for the new and strengthened records are in `tests/unit/test_prelaunch_compliance_checklist_2026_12_9.py`.

Policy catalog `2026.12.8`, 151 policies (was 151). Contract `1.0` is unchanged. No policy id was added or removed.

- Ten existing pre launch legal and compliance records strengthened in place from Murphmaxxing (@murphmaxxing), 10 ways your vibecoded app is getting sued, https://www.murphmaxxing.com/vault/10-ways-to-get-your-app-sued. Each check already had a record, so the catalog did not add a duplicate id. Original rules were kept.
- Nine compliance records: `compliance.privacy-policy-present` (a real, reachable privacy policy linked from the app, footer, and signup), `compliance.privacy-collection-disclosure` (forms, auth, analytics, and database models match the policy), `compliance.ai-processing-disclosure` (LLM or AI SDK use is stated, including training use), `compliance.subprocessor-disclosure` (analytics, AI providers, payments, email, storage, and auth are named), `compliance.promised-deletion` (purge S3, R2, Supabase, GCS, or Blob objects; a soft-deleted row is not enough), `compliance.authentic-testimonials` (placeholder, fabricated, or AI-generated testimonials, reviews, logos, and star ratings), `compliance.cancel-parity` (self-serve click-to-cancel with no support-only trap), `compliance.trial-renewal-notice` (pre-charge trial-ending reminder and billing disclosure), and `compliance.crisis-signposting` (crisis or self-harm detection and a helpline or escalation response).
- One infrastructure record: `infrastructure.public-object-storage` (private user-upload buckets are not public-read or anonymously listable).
- Each strengthened record cites the checklist. UK GDPR, GDPR, ICO, DMCC Act, FTC, and CCPA/CPRA are named as context. The checks remain engineering checks, not legal conclusions. Figures and claims in the checklist are the creator's and are not verified here.
- `guardian_route_skills` compliance keywords now include testimonial, subscription, free trial, chatbot, self-harm, pre launch, CCPA, and lawsuit.
- Tests for the strengthened records are in `tests/unit/test_prelaunch_legal_checks_2026_12_8.py`.


- `guardian_route_skills` is the recommended front door for choosing a skill. It scores bundled skills and policy groups with keyword, tag, domain, file-path, stage, and stack matching, then returns only the top 1–3 compact matches. `limit` defaults to 3 and is clamped to 1..3. An empty or unmatched task returns a fallback instead of the library. `guardian_suggest_skills` stays available and still returns skill text when asked.
- `general.bundled-skills` now tells the agent to call `guardian_route_skills` first, then load only the named skill.
- Dev lockfile updates `filelock` from 4.2.10 to 4.7.0 so `pip-audit` passes.

Policy catalog `2026.12.7`, 151 policies (was 146). Contract `1.0` is unchanged. No policy id was removed.

- Five new records from The Coding Sloth YouTube video AI Skills That ACTUALLY Stop The Slop, 4 December 2026, https://youtu.be/e4fd9cG3N2Q/: `general.code-slop-cleanup` in `policies/general/engineering.py` (review finished changes for useless comments, unnecessary tests, and lazy any types, and keep design boring and maintainable), `architecture.structural-slop-review` in `policies/assurance.py` (find tangled code and over-fragmented tiny modules, then report and plan with the owner before changing structure), `general.requirements-questions` in `policies/general/engineering.py` (interview the owner when a request is ambiguous, with a recommended default on each question), `general.verify-like-a-user` in `policies/general/engineering.py` (do not accept a done or tests-pass claim alone; keep an app-specific verification procedure and save proof), and `frontend.ui-slop-workflow` in `policies/frontend/ui.py` (the three-step UI polish order: design direction, interface refinement, then purposeful animation; recommended severity).
- Each new record cites the video in its references and names related existing policies on a Related line instead of duplicating them: `general.quality` and `backend.typescript`; `architecture.boundaries`; `general.testing`; `frontend.visual-craft-and-antipatterns`, `frontend.design-engineering`, and `general.bundled-skills`.
- The video's figures and claims are the creator's and are not verified here.
- Tests for the five new records are in `tests/unit/test_youtube_rules_e4fd9cG3N2Q.py`.

Policy catalog `2026.12.6`, 146 policies (was 144). Contract `1.0` is unchanged. No policy id was removed.

- Two new records from an Instagram reel by Ryan Naghibzadeh - App Marketing & Growth (@ryannaghib), 24 November 2026, https://www.instagram.com/reel/DgHE7O6Omft/, titled What a hacker tries next on your vibe coded app, Part 2: `security.refund-revokes-entitlement` in `policies/compliance/consumer.py` (a refund or revoked purchase removes the paid access, including app store refunds) and `compliance.upload-location-metadata` in the same file (strip GPS and device metadata from uploaded photos before others can see them).
- Ten existing records strengthened in place from the same reel, with their original rules kept: `security.account-enumeration` (one generic login error), `security.direct-view-access-control` (listing routes such as /api/users need permission), `security.client-trusted-pricing` (paid status stays on the server), `security.account-takeover` (reset link only to the email on file, and other sessions end after a password change), `security.vector-store-isolation` (the app's AI only answers from the caller's own data), `compliance.promised-deletion` (deleted messages are not returned by the API), `security.email-sender-authentication` (SPF and DMARC published and passing), `security.source-map-exposure` (original source not loadable in the browser), `general.api` (no debug error pages that show database credentials), and `infrastructure.public-object-storage` (user upload buckets are private with no unchecked download all).
- Each new or strengthened record cites the reel in its references. The reel's figures and claims are the creator's and are not verified here.
- Tests for the new and strengthened records are in `tests/unit/test_reel_rules_DgHE7O6Omft.py`.

Policy catalog `2026.12.5`, 144 policies (was 141). Contract `1.0` is unchanged. No policy id was removed.

- Three new compliance records from an Instagram reel by Bloopy and AI (@bloopyai), 3 December 2026, https://www.instagram.com/reel/DgfuEejyaTn/: `compliance.self-hosted-fonts`, `compliance.session-recording-input-masking`, and `compliance.user-upload-copyright-agent`.
- Three existing records strengthened in place from the same reel, with their original rules kept: `compliance.childrens-data` (ask for age on signup), `compliance.price-transparency` (renewal stated next to the buy button), and `compliance.marketing-unsubscribe` (unsubscribe and a real postal address in launch emails).
- Each new or strengthened record cites the reel in its references. The reel's figures and claims are the creator's and are not verified here.
- Tests for the new and strengthened records are in `tests/unit/test_reel_rules_DgfuEejyaTn.py`.

Policy catalog `2026.12.4`, 141 policies (was 139). Contract `1.0` is unchanged. No policy id was removed.

- Two new records from an Instagram reel by Omer | AI & Startups (@omerkhaaan), 14 December 2026, https://www.instagram.com/reel/Dg75BdYoAUQ/: `infrastructure.spend-caps-and-rate-limits` in `policies/infrastructure/platforms.py` (a hard spend cap and rate limits on billable meters, including static sites and free plans, because a budget alert does not stop spend) and `compliance.text-message-consent` in `policies/compliance/consumer.py` (consent before texting, recorded and checked before a send).
- Three existing records strengthened in place from the same reel, with their original rules kept: `security.open-database` (row level security on every table a browser or mobile client can query, since the public key is in the client JavaScript), `frontend.ui` (alt text on every image, alongside its existing keyboard rule), and `backend.circular-trigger-protection` (no self triggering functions).
- Each new or strengthened record cites the reel in its references. The reel's figures and claims are the creator's and are not verified here.
- Tests for the new and strengthened records are in `tests/unit/test_reel_rules_2026_12_4.py`.

Earlier in this release:

Policy catalog `2026.12.3`, 139 policies (was 124). Contract `1.0` is unchanged. No policy id was removed.

- Fourteen security policies appended to `policies/security/controls.py`: Next.js security headers, exposed .git directory, Supabase storage policies, client trusted pricing, open database, third party script integrity (Polyfill.io), SMS pumping, JWT secret strength, account takeover, subdomain takeover, source map exposure, user impersonation, SSRF, and paywall domain bypass. Each is a warning if not followed for production apps, with prevention rules and a secure coding pattern.
- Six existing records strengthened in place, with their original rules kept: `security.credential-stuffing`, `security.prompt-injection`, `security.path-traversal`, `security.clickjacking`, `security.redis-access-control` (the OpenRedis check), and `backend.race-and-toctou`. Each gains the production warning line, a secure coding pattern, and related ids.
- Cross references added to the references of `security.identity`, `security.backend`, `security.application`, `security.supply-chain`, `security.direct-view-access-control`, and `infrastructure.public-object-storage`, pointing at the new detailed checks.
- `frontend.ui-support-patterns` lists twenty recommended UX support patterns. `frontend.visual-craft-and-antipatterns` is unchanged.
- `policies/areas.py` groups records into security, legal, ui, and engineering areas.
- Routing: specific vulnerability names (SSRF, clickjacking, path traversal, account takeover, source maps, paywall, and others) classify as security, and they win over the React button or dashboard heuristic. Short tokens such as sql, xss, csrf, and jwt now match only as whole words, so PostgreSQL or MySQL alone no longer classifies as security.


Earlier in this release:

Policy catalog `2026.12.1`. Contract `1.0` is unchanged. Thirteen security policies were appended to `policies/security/controls.py`. Existing policy text is unchanged.

- HTTP/2 rapid reset, username length limits, SAML validation, email sender authentication, Redis access control, request smuggling, cache poisoning, trusted client IP, direct view access control, secure random tokens, timing safe comparison, padding oracle protection, and prototype pollution.
- Rollback target for the catalog is `2026.11.3`.
- Nine compliance policies were appended to `policies/compliance/consumer.py`, each marked as a warning if not followed for production apps: face recognition consent, voice AI recording notice, face scan notice, kids' data in AI, kids' voice retention, no AI lawyer claim, no false specialist claim, no training on user uploads, and no counterfeit cash or face scraping.
- One UI policy, `frontend.visual-craft-and-antipatterns`, was appended to `policies/frontend/ui.py` with nine design rules and twenty visual anti patterns, each a warning if not followed for production apps.
- Catalog `2026.12.2` adds `general.bundled-skills` and a new tool, `guardian_suggest_skills`, which recommends bundled copies of four shared skills (Heydamir unslop, Emil Kowalski design engineering, creative design, psychological design) stored under `src/engineering_guardian/skills/library/`. Guardian returns skill text and does not run skills.

## 1.3.0

Policy catalog `2026.11.3`. Contract `1.0` is unchanged. The new tool and its models are additive. Existing policy text is unchanged.

- `general.model-cost-authorization` tells an agent to classify a task, prefer the cheapest adequate model tier, and get explicit authorization before a premium tier.
- `guardian_suggest_models` returns a local, relative catalog grouped by economy, standard, and premium. It does not call a provider. The recommended default is never premium. Premium rows set `requires_authorization`. The caller chooses. Prices and tier placement need periodic review.
- Resource and abuse policies cover greeting floods, image uploads, voice sessions, resize loops, and the other loop and exhaustion cases that were not already required by `general.api`, `performance.api`, or `reliability.operations`.
- Gap policies cover the controls the previous catalog left weak or absent, including path traversal, CSRF, prompt injection, and the rest of the map in [docs/coverage-matrix.md](docs/coverage-matrix.md).
- Compliance policies in `policies/compliance/consumer.py` are engineering checks for privacy disclosures, deletion, billing parity, consent, and crisis signposting. They do not state fines.
- Rollback target for the catalog is `2026.11.2`.

## 1.2.0

Policy catalog `2026.11.2`. Contract `1.0` is unchanged: the new response fields are additive.

- `frontend.design-engineering` encodes Emil Kowalski's emil-design-eng rules (https://github.com/emilkowalski/skills, MIT License). `guardian_review_ui` returns those rules and a Before / After / Why table for matches in the submitted text. UI and frontend implementation plans return them in `design_engineering`.
- Use primitives when needed. `general.quality` and the frontend policies say to reach for an accessible UI primitive (such as Radix or another headless or base component), a design-system primitive, or a language or framework built-in where one fits. Plans, `guardian_review_changes`, and `guardian_review_ui` repeat the rule.
- Rollback target for the catalog is `2026.11.1`.

## 1.1.0

Policy catalog `2026.11.1`. Contract `1.0` is unchanged: new request fields are optional and new tools are additive.

- Check records now carry tool, revision, exit code, attestation, and a trust class. A pass without those fields is an agent assertion. At MEDIUM and above it does not satisfy a required gate.
- SARIF documents are ingested as submitted. A failed invocation contributes no findings. Guardian still does not run the scanner.
- Regression snapshots are classified. Architecture rules are suggested only for a declared boundary. API and SQL diffs report breaking and destructive changes.
- Reliability and design guidance follow the declared system. Design review does not claim to have seen pixels.
- GitHub Actions workflow text uses `contents: read` and names no secrets. Branch protection remains a repository setting.
- Benchmark comparison reports direction and sample size. It does not run the suite or emit a quality percentage.
- Policy conflicts are reported. Proposals stay unapplied. Rollback target for the catalog is `2026.11.0`.
- Payload disclosure lists fields and sizes. This build still stores nothing and does not log source.

## 1.0.0

Initial MCP server: policy selection, heuristic review, evidence gates, skill proposals, and the authenticated Streamable HTTP transport.
