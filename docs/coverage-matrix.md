# Coverage matrix

Catalog `2026.12.10`. This maps each named framework item to the policy ids that carry the check. A policy is a record the coding agent applies. It is not a certification, a scan, or a legal conclusion.

## OWASP Top 10 2021

| Item | Policy ids |
| --- | --- |
| A01 Broken Access Control | `security.backend`, `security.function-level-authorization`, `security.mass-assignment` |
| A02 Cryptographic Failures | `security.data`, `security.sensitive-data`, `security.password-hashing`, `security.identity` |
| A03 Injection | `security.backend`, `security.data`, `security.application`, `security.path-traversal`, `security.xxe`, `backend.python`, `backend.javascript`, `security.model-output-handling` |
| A04 Insecure Design | `security.sensitive-business-flow`, `general.quality`, `architecture.boundaries` |
| A05 Security Misconfiguration | `security.infrastructure`, `infrastructure.docker`, `infrastructure.kubernetes`, `security.application`, `security.clickjacking` |
| A06 Vulnerable and Outdated Components | `security.supply-chain`, `security.dependency-confusion` |
| A07 Identification and Authentication Failures | `security.identity`, `security.account-enumeration`, `security.credential-stuffing`, `security.multi-factor-authentication` |
| A08 Software and Data Integrity Failures | `security.supply-chain`, `security.untrusted-deserialization`, `security.cicd-integrity`, `security.dependency-confusion`, `backend.python` |
| A09 Security Logging and Monitoring Failures | `security.audit-logging`, `security.data`, `security.sensitive-data` |
| A10 Server-Side Request Forgery | `security.ssrf`, `security.backend` |

## OWASP API Security Top 10 2023

| Item | Policy ids |
| --- | --- |
| API1 Broken Object Level Authorization | `security.backend` |
| API2 Broken Authentication | `security.identity`, `security.webhook-signatures`, `security.multi-factor-authentication` |
| API3 Broken Object Property Level Authorization and mass assignment | `security.mass-assignment` |
| API4 Unrestricted Resource Consumption | `security.backend`, `general.api`, `performance.api`, `security.greeting-flood-protection`, `security.image-upload-abuse-protection`, `security.voice-session-abuse-protection`, `security.agent-call-loop-protection`, `security.graphql-query-limits`, `security.archive-bomb-protection`, `security.notification-fanout-limit`, `performance.homepage-post-pagination`, `backend.queue-backpressure`, `backend.export-generation-limit` |
| API5 Broken Function Level Authorization | `security.function-level-authorization` |
| API6 Unrestricted Access to Sensitive Business Flows | `security.sensitive-business-flow` |
| API7 Server-Side Request Forgery | `security.ssrf`, `security.backend` |
| API8 Security Misconfiguration | `security.infrastructure`, `infrastructure.docker`, `infrastructure.kubernetes`, `security.application` |
| API9 Improper Inventory Management | `security.api-inventory` |
| API10 Unsafe Consumption of APIs | `security.third-party-response-validation`, `general.api`, `security.backend` |

## OWASP LLM Top 10 2025

| Item | Policy ids |
| --- | --- |
| Prompt injection, direct and indirect | `security.prompt-injection`, `security.mcp` |
| Sensitive information disclosure | `security.sensitive-data`, `privacy.transmission`, `security.application`, `security.model-output-handling` |
| Supply chain | `security.supply-chain` |
| Data and model poisoning | `security.model-data-poisoning` |
| Improper output handling | `security.model-output-handling`, `security.application` |
| Excessive agency | `security.excessive-agency`, `security.mcp` |
| System prompt leakage | `security.system-prompt-confidentiality` |
| Vector and embedding weaknesses | `security.vector-store-isolation` |
| Misinformation | `reliability.model-grounding` |
| Unbounded consumption | `general.model-cost-authorization`, `security.greeting-flood-protection`, `security.voice-session-abuse-protection`, `security.agent-call-loop-protection`, `security.image-upload-abuse-protection` |

## CWE Top 25 (2024)

| Rank | CWE | Policy ids |
| --- | --- | --- |
| 1 | CWE-79 Cross-site scripting | `security.application` |
| 2 | CWE-787 Out-of-bounds write | `backend.native-memory-safety` |
| 3 | CWE-89 SQL injection | `security.backend`, `security.data` |
| 4 | CWE-352 CSRF | `security.csrf` |
| 5 | CWE-22 Path traversal | `security.path-traversal` |
| 6 | CWE-125 Out-of-bounds read | `backend.native-memory-safety` |
| 7 | CWE-78 OS command injection | `security.backend` |
| 8 | CWE-416 Use after free | `backend.native-memory-safety` |
| 9 | CWE-862 Missing authorization | `security.backend` |
| 10 | CWE-434 Unrestricted upload of a dangerous type | `security.dangerous-upload-types`, `security.image-upload-abuse-protection` |
| 11 | CWE-94 Code injection | `backend.python`, `backend.javascript`, `security.prompt-injection` |
| 12 | CWE-20 Improper input validation | `general.api`, `security.backend` |
| 13 | CWE-77 Command injection | `security.backend` |
| 14 | CWE-287 Improper authentication | `security.identity` |
| 15 | CWE-269 Improper privilege management | `security.function-level-authorization`, `security.identity`, `infrastructure.iam-least-privilege` |
| 16 | CWE-502 Deserialization of untrusted data | `security.untrusted-deserialization`, `backend.python` |
| 17 | CWE-200 Exposure of sensitive information | `security.sensitive-data`, `security.application`, `privacy.transmission`, `security.data` |
| 18 | CWE-863 Incorrect authorization | `security.backend` |
| 19 | CWE-918 Server-side request forgery | `security.backend` |
| 20 | CWE-119 Buffer bounds | `backend.native-memory-safety` |
| 21 | CWE-476 NULL pointer dereference | `backend.native-memory-safety`, `general.quality` |
| 22 | CWE-798 Hard-coded credentials | `security.identity`, `security.infrastructure`, `security.supply-chain` |
| 23 | CWE-190 Integer overflow | `backend.native-memory-safety` |
| 24 | CWE-400 Uncontrolled resource consumption | `security.backend`, `performance.api`, `security.greeting-flood-protection`, `security.voice-session-abuse-protection`, `backend.queue-backpressure`, `infrastructure.autoscaling-cost-cap` |
| 25 | CWE-306 Missing authentication for a critical function | `security.identity`, `security.backend` |

Related weakness ids used by the loop batch, outside the Top 25 ranking: CWE-770 (`security.image-upload-abuse-protection`, `performance.homepage-post-pagination`, `backend.export-generation-limit`), CWE-674 and CWE-835 (`security.agent-call-loop-protection`, `backend.infinite-resize-loop-protection`, `backend.circular-trigger-protection`, `backend.crawl-loop-protection`), CWE-834 is the same iteration cap as CWE-674 for those records, CWE-401 (`backend.unbounded-state-growth`), CWE-1333 (`security.regex-exhaustion`), CWE-799 (`security.greeting-flood-protection`, `security.notification-fanout-limit`, `security.credential-stuffing`).

## Cloud and application patterns

| Pattern | Policy ids |
| --- | --- |
| Secrets in the repository or a baked image | `security.identity`, `security.infrastructure`, `security.supply-chain`, `backend.python`, `infrastructure.docker` |
| IAM over-privilege | `infrastructure.iam-least-privilege`, `security.data`, `infrastructure.kubernetes` |
| Public object storage | `infrastructure.public-object-storage` |
| IMDS and link-local SSRF | `security.backend` |
| Dependency confusion and typosquatting | `security.dependency-confusion`, `security.supply-chain` |
| CI/CD poisoning | `security.cicd-integrity` |
| OAuth redirect and token leakage | `security.redirect-allowlist`, `security.application`, `security.identity` |
| CSRF | `security.csrf` |
| Clickjacking | `security.clickjacking` |
| Open redirect | `security.redirect-allowlist` |
| Insecure deserialization | `security.untrusted-deserialization`, `backend.python` |
| Path traversal | `security.path-traversal` |
| XXE | `security.xxe` |
| Race conditions and TOCTOU | `backend.race-and-toctou` |
| Account enumeration | `security.account-enumeration` |
| Credential stuffing | `security.credential-stuffing`, `security.backend` |
| MFA bypass | `security.multi-factor-authentication` |
| Webhook signature verification | `security.webhook-signatures` |
| MCP tool poisoning and confused deputy | `security.mcp` |
| MCP rug pull, token passthrough, and cross-server shadowing | `security.mcp-tool-integrity` |

## Security checks added in catalog 2026.12.1

| Check | Policy id |
| --- | --- |
| HTTP/2 rapid reset | `security.http2-rapid-reset` |
| Username length limit (requested as 52 character username) | `security.username-length-limit` |
| SAML bypass | `security.saml-validation` |
| No auth email spoofing | `security.email-sender-authentication` |
| Redis rejection or abuse | `security.redis-access-control` |
| Request smuggling | `security.request-smuggling` |
| Cache poisoning | `security.cache-poisoning` |
| Spoofed IP header | `security.trusted-client-ip` |
| View bypass through a direct URL | `security.direct-view-access-control` |
| Weak random tokens (Math.random) | `security.secure-random-tokens` |
| Timing attacks | `security.timing-safe-comparison` |
| Padding oracle | `security.padding-oracle-protection` |
| Prototype pollution | `security.prototype-pollution` |

Already covered before this catalog: JWT algorithm confusion and unsigned JWTs by `security.identity`, GraphQL alias abuse by `security.graphql-query-limits`, and 2FA code replay by `security.multi-factor-authentication`.

## Security checks added in catalog 2026.12.3

Each is a warning if not followed for production apps.

| Check (as requested) | Policy id |
| --- | --- |
| Next.js header misconfiguration | `security.nextjs-security-headers` (new) |
| Exposed .git folder | `security.exposed-git-directory` (new) |
| Supabase storage misconfiguration | `security.supabase-storage-policies` (new), related `infrastructure.public-object-storage` |
| Pricing exposed from the browser | `security.client-trusted-pricing` (new) |
| Credential stuffing | `security.credential-stuffing` (strengthened) |
| Open database | `security.open-database` (new) |
| Polyfill.io supply chain risk | `security.third-party-script-integrity` (new), related `security.supply-chain` |
| SMS pumping | `security.sms-pumping` (new) |
| Prompt injection | `security.prompt-injection` (strengthened) |
| Weak JWT secrets | `security.jwt-secret-strength` (new), related `security.identity` |
| Race condition | `backend.race-and-toctou` (strengthened) |
| Account takeover hijacking | `security.account-takeover` (new) |
| Subdomain takeover | `security.subdomain-takeover` (new) |
| Path traversal | `security.path-traversal` (strengthened) |
| Clickjacking | `security.clickjacking` (strengthened) |
| Source map exposure | `security.source-map-exposure` (new) |
| User emulation abuse | `security.user-impersonation` (new) |
| OpenRedis misconfiguration | `security.redis-access-control` (strengthened) |
| SSRF | `security.ssrf` (new), related `security.backend` |
| Paywall skipped by changing the domain | `security.paywall-domain-bypass` (new), related `security.direct-view-access-control` |

## Resource loops considered

| Pattern | Policy ids |
| --- | --- |
| Recursive agent and tool calls | `security.agent-call-loop-protection` |
| Unbounded queues | `backend.queue-backpressure` |
| Circular event triggers other than image derivatives | `backend.circular-trigger-protection` |
| Image resize re-entry | `backend.infinite-resize-loop-protection` |
| Accumulating memory | `backend.unbounded-state-growth` |
| Pagination and crawl loops | `backend.crawl-loop-protection`, `performance.homepage-post-pagination` |
| Overlapping scheduled jobs | `backend.scheduled-job-overlap` |
| ReDoS | `security.regex-exhaustion` |
| GraphQL depth and complexity | `security.graphql-query-limits` |
| Archive decompression bombs | `security.archive-bomb-protection` |
| Image decompression bombs | `security.image-upload-abuse-protection` |
| Notification fan-out | `security.notification-fanout-limit` |
| Runaway autoscaling | `infrastructure.autoscaling-cost-cap` |
| Log flooding | `backend.log-flood-protection` |
| RAG reindex loops | `backend.rag-reindex-loop-protection` |
| Unbounded export files | `backend.export-generation-limit` |
| Greeting quota drain | `security.greeting-flood-protection` |
| Long voice sessions | `security.voice-session-abuse-protection` |
| Homepage full history | `performance.homepage-post-pagination` |
| Premium model by default | `general.model-cost-authorization` |

Webhook retry storms and cross-layer retry amplification are not separate records. `general.api`, `performance.api`, and `reliability.operations` already require timeouts, backoff, and no blind retry of a non-idempotent call. Inbound webhook authenticity and idempotency are `security.webhook-signatures`.

## Compliance and consumer protection

These are engineering checks for an app the agent builds or reviews. They do not state a fine or a legal conclusion.

| Issue | Policy ids |
| --- | --- |
| App ships without a privacy policy | `compliance.privacy-policy-present` |
| Privacy policy does not disclose personal data collection | `compliance.privacy-collection-disclosure` |
| Privacy policy does not disclose AI or LLM processing | `compliance.ai-processing-disclosure` |
| Privacy policy does not name processors | `compliance.subprocessor-disclosure` |
| Promised deletion is not applied to storage and backups | `compliance.promised-deletion` |
| Storage bucket set to public | `infrastructure.public-object-storage` |
| Fabricated testimonials or reviews | `compliance.authentic-testimonials` |
| Cancellation takes more steps than signup | `compliance.cancel-parity` |
| Face recognition without consent or alternative | `compliance.face-recognition-consent` |
| Voice AI recording without notice | `compliance.voice-ai-recording-notice` |
| Face scan without notice of purpose and storage | `compliance.face-scan-notice` |
| Kids' data sent to AI | `compliance.kids-data-in-ai` |
| Kids' voice kept by AI | `compliance.kids-voice-retention` |
| AI claiming to be a lawyer | `compliance.no-ai-lawyer-claim` |
| AI claiming to be a specialist it is not | `compliance.no-false-specialist-claim` |
| Training on user uploads without agreement | `compliance.no-training-on-user-uploads` |
| Counterfeit cash and face scraping | `compliance.no-counterfeit-or-face-scraping` |
| Free trial charges without a reminder or a renewal disclosure | `compliance.trial-renewal-notice` |
| Chatbot has no crisis response | `compliance.crisis-signposting` |
| Cookie consent before non-essential trackers | `compliance.cookie-consent` |
| Access, export, and erasure requests | `compliance.data-subject-requests` |
| Age gating and children's data | `compliance.childrens-data` |
| Disclosure that a person is interacting with AI, and labeling of generated media | `compliance.ai-interaction-disclosure` |
| WCAG 2.2 AA baseline | `frontend.ui` |
| Terms of service and refund policy at checkout | `compliance.checkout-terms` |
| Pre-ticked consent and confirmshaming | `compliance.unticked-consent` |
| Marketing email consent and unsubscribe | `compliance.marketing-unsubscribe` |
| Personal data in logs and analytics | `security.data`, `security.sensitive-data`, `security.application`, `privacy.transmission` |
| Mandatory fees hidden until the last checkout step | `compliance.price-transparency` |
| International transfer or residency disclosure | `compliance.transfer-disclosure` |
| Cookie policy naming cookies, trackers, and purposes | `compliance.cookie-policy-present` |
| Collect only needed data | `compliance.data-minimization` |
| Dark patterns, trick opt-outs, and hidden toggles | `compliance.no-dark-patterns` |
| Unsupported marketing, performance, financial, legal, or health claims | `compliance.substantiated-claims` |
| Legal entity name, address, and support email | `compliance.business-details-present` |
| Commercial licences for stock photos, icons, fonts, and media | `compliance.licensed-media` |

`security.application` recommends a CSRF token and a framing policy. Those recommendations were not treated as enough, so `security.csrf` and `security.clickjacking` make the checks mandatory. `security.sensitive-data` requires a retention note for confidential data and does not replace `compliance.promised-deletion`.

## Launch cost and safety rules added in catalog 2026.12.4

Source: Instagram reel by Omer | AI & Startups (@omerkhaaan), 14 December 2026, https://www.instagram.com/reel/Dg75BdYoAUQ/.

| Rule from the reel | Policy id |
| --- | --- |
| Spend caps and rate limits | `infrastructure.spend-caps-and-rate-limits` (new), related `infrastructure.autoscaling-cost-cap` |
| Keyboard and alt text | `frontend.ui` (strengthened), related `frontend.react` |
| Row level security on every table | `security.open-database` (strengthened), related `security.supabase-storage-policies` |
| Consent before texting | `compliance.text-message-consent` (new), related `compliance.unticked-consent` and `security.sms-pumping` |
| No self triggering functions | `backend.circular-trigger-protection` (strengthened) |

## Pre launch checks added in catalog 2026.12.5 (reel DgfuEejyaTn)

Source: Instagram reel by Bloopy and AI (@bloopyai), 3 December 2026, https://www.instagram.com/reel/DgfuEejyaTn/.

| Check from the reel | Policy id |
| --- | --- |
| Google Fonts: host font files yourself | `compliance.self-hosted-fonts` (new) |
| Analytics: do not record what people type | `compliance.session-recording-input-masking` (new) |
| Signup forms: ask for age | `compliance.childrens-data` (strengthened) |
| Profile pictures: copyright reports and agent for user uploads | `compliance.user-upload-copyright-agent` (new) |
| Stripe checkout: renewal stated next to the buy button | `compliance.price-transparency` (strengthened), related `compliance.trial-renewal-notice` |
| Launch emails: unsubscribe and a real address | `compliance.marketing-unsubscribe` (strengthened) |

## Vulnerability checks added in catalog 2026.12.6 (reel DgHE7O6Omft)

Source: Instagram reel by Ryan Naghibzadeh - App Marketing & Growth (@ryannaghib), 24 November 2026, https://www.instagram.com/reel/DgHE7O6Omft/. The on screen list is titled What a hacker tries next on your vibe coded app, Part 2.

| Check from the reel | Policy id |
| --- | --- |
| 1. Random email at login: one generic login error | `security.account-enumeration` (strengthened) |
| 2. Type /api/users: listing routes need permission | `security.direct-view-access-control` (strengthened), related `security.function-level-authorization` |
| 3. Flip premium to true: paid status stays on the server | `security.client-trusted-pricing` (strengthened), related `security.mass-assignment` |
| 4. Refund, keep premium: a refund removes paid access | `security.refund-revokes-entitlement` (new), related `security.webhook-signatures` |
| 5. Reset link to my email: reset only to the email on file | `security.account-takeover` (strengthened) |
| 6. Stay logged in: other sessions end after a password change | `security.account-takeover` (strengthened), related `security.identity` |
| 7. Ask your AI for uploads: the AI only answers from the caller's own data | `security.vector-store-isolation` (strengthened) |
| 8. Read deleted messages: deleted content is not returned by the API | `compliance.promised-deletion` (strengthened) |
| 9. Home address in photos: strip location metadata from uploads | `compliance.upload-location-metadata` (new) |
| 10. Fake emails from you: SPF and DMARC published and passing | `security.email-sender-authentication` (strengthened) |
| 11. Copy your whole code: no original source in the browser | `security.source-map-exposure` (strengthened), related `security.exposed-git-directory` |
| 12. Database password in error: no debug error pages with credentials | `general.api` (strengthened), related `security.api-inventory` |
| 13. Download every photo: user upload buckets are private | `infrastructure.public-object-storage` (strengthened), related `security.supabase-storage-policies` |

## Anti-slop checks added in catalog 2026.12.7 (YouTube e4fd9cG3N2Q)

Source: YouTube video by The Coding Sloth, 4 December 2026, https://youtu.be/e4fd9cG3N2Q/, titled AI Skills That ACTUALLY Stop The Slop.

| Check from the video | Policy id |
| --- | --- |
| Code slop: useless comments, unnecessary tests, lazy any types, spaghetti growth, poor design accepted because it works | `general.code-slop-cleanup` (new), related `general.quality` and `backend.typescript` |
| Structural slop: tangled code and over-fragmented tiny modules | `architecture.structural-slop-review` (new), related `architecture.boundaries` |
| Human slop: ambiguous requests built without interviewing the owner | `general.requirements-questions` (new) |
| Trust-me slop: done or tests pass accepted without user-like proof | `general.verify-like-a-user` (new), related `general.testing` |
| UI slop: generic design, skipped refinement, and unnecessary animation | `frontend.ui-slop-workflow` (new, recommended), related `frontend.visual-craft-and-antipatterns`, `frontend.design-engineering`, and `general.bundled-skills` |

## Pre launch legal checks strengthened in catalog 2026.12.8

Source: Murphmaxxing (@murphmaxxing), 10 ways your vibecoded app is getting sued, https://www.murphmaxxing.com/vault/10-ways-to-get-your-app-sued. Each check already had a policy id, so the records were strengthened in place. Figures and claims in the checklist are the creator's and are not verified here.

| Check from the checklist | Policy id |
| --- | --- |
| 1. No privacy policy: a real, reachable page linked from the app, footer, and signup | `compliance.privacy-policy-present` (strengthened) |
| 2. Privacy policy silent on collection: forms, auth, analytics, and database models match the policy | `compliance.privacy-collection-disclosure` (strengthened) |
| 3. Privacy policy silent on AI: LLM or AI SDK use is stated | `compliance.ai-processing-disclosure` (strengthened), related `compliance.ai-interaction-disclosure` |
| 4. Unnamed third parties: analytics, AI providers, payments, email, storage, and auth | `compliance.subprocessor-disclosure` (strengthened), related `compliance.transfer-disclosure` |
| 5. Promised deletion left in storage: purge S3, R2, Supabase, GCS, or Blob objects | `compliance.promised-deletion` (strengthened), related `compliance.data-subject-requests` |
| 6. Public storage bucket: private user uploads are not public-read or anonymously listable | `infrastructure.public-object-storage` (strengthened), related `security.supabase-storage-policies` |
| 7. Fake testimonials: placeholder, fabricated, or AI-generated reviews, logos, and star ratings | `compliance.authentic-testimonials` (strengthened) |
| 8. Cancel harder than signup: self-serve click-to-cancel with no support-only trap | `compliance.cancel-parity` (strengthened) |
| 9. Trial auto charge with no reminder: pre-charge reminder and billing disclosure | `compliance.trial-renewal-notice` (strengthened), related `compliance.price-transparency` |
| 10. Chatbot with no self-harm response: crisis detection and a helpline or escalation path | `compliance.crisis-signposting` (strengthened), related `compliance.ai-interaction-disclosure` |

## Pre launch compliance checklist added in catalog 2026.12.9

Twenty legal, privacy, consumer protection, and accessibility checks. Existing records were strengthened in place. New ids were added only where the catalog had no dedicated policy. These are engineering checks, not legal conclusions.

| Check | Policy id |
| --- | --- |
| 1. Privacy policy linked before data collection | `compliance.privacy-policy-present` (strengthened) |
| 2. Terms of service linked at signup and checkout | `compliance.checkout-terms` (strengthened) |
| 3. Refund, cancellation, and cooling-off terms before purchase | `compliance.checkout-terms` (strengthened) |
| 4. Cookie policy naming cookies, trackers, and purposes | `compliance.cookie-policy-present` (new), related `compliance.cookie-consent` |
| 5. Cookie consent banner with reject as easy as accept | `compliance.cookie-consent` (strengthened) |
| 6. Unchecked opt-in checkboxes for marketing, terms, and data use | `compliance.unticked-consent` (strengthened) |
| 7. Collect only needed data | `compliance.data-minimization` (new), related `compliance.privacy-collection-disclosure` |
| 8. Audit third-party scripts, pixels, analytics, and SDKs | `compliance.subprocessor-disclosure` (strengthened), related `compliance.cookie-consent` and `security.third-party-script-integrity` |
| 9. Remove dark patterns | `compliance.no-dark-patterns` (new), related `compliance.cancel-parity` and `compliance.unticked-consent` |
| 10. No hidden fees, taxes, or renewal rates | `compliance.price-transparency` (strengthened) |
| 11. No fake reviews, trust badges, or synthetic social proof | `compliance.authentic-testimonials` (strengthened) |
| 12. No unsupported marketing, performance, financial, legal, or health claims | `compliance.substantiated-claims` (new) |
| 13. Meaningful alt text, or empty alt for decorative images | `frontend.ui` (strengthened), related `frontend.react` |
| 14. WCAG AA contrast 4.5:1 normal text and 3:1 large text and UI | `frontend.ui` (strengthened) |
| 15. Keyboard navigation, visible focus, Escape, no keyboard traps | `frontend.ui` (strengthened) |
| 16. Legal entity name, address, and support email | `compliance.business-details-present` (new) |
| 17. Age gating and verifiable parental consent | `compliance.childrens-data` (strengthened), related `compliance.kids-data-in-ai` |
| 18. One-click unsubscribe and preference management | `compliance.marketing-unsubscribe` (strengthened) |
| 19. Commercial licences and attribution for stock media | `compliance.licensed-media` (new), related `compliance.self-hosted-fonts` |
| 20. Self-service data deletion and GDPR or CCPA erasure path | `compliance.data-subject-requests` (strengthened), related `compliance.promised-deletion` |

## Vibe-coded app security checks added in catalog 2026.12.10

Thirteen checks from two vibe-coded app security checklists. Existing records were left unchanged when they already fully covered a check. New ids were added only where the catalog had no dedicated policy. Figures and claims in the checklists are the creators' and are not verified here.

| Check | Policy id |
| --- | --- |
| 1. Delete test or seeded admin accounts before launch | `security.seeded-admin-accounts` (new), related `security.identity` and `security.function-level-authorization` |
| 2. Keep API keys on the server and revoke a key that appeared in client code | `security.identity` (strengthened), related `security.source-map-exposure` |
| 3. Never trust prices, totals, or discounts sent from the browser | `security.client-trusted-pricing` |
| 4. Never let users pick or overwrite their own role | `security.mass-assignment`, related `security.identity` and `security.function-level-authorization` |
| 5. Require human confirmation before an AI agent deletes or destroys | `security.excessive-agency`, related `security.mcp` |
| 6. Enable row level security on every database table | `security.open-database` |
| 7. Reject negative quantities and negative monetary amounts | `security.client-trusted-pricing` |
| 8. Prevent coupon or promo code reuse and stacking | `security.coupon-redemption-abuse` (new), related `security.client-trusted-pricing`, `security.sensitive-business-flow`, and `backend.race-and-toctou` |
| 9. Verify payment webhooks and gateway status before marking an order Paid | `security.webhook-signatures` (strengthened), related `security.client-trusted-pricing` (strengthened) |
| 10. Keep prompt injection from triggering unauthorized mutating or financial actions | `security.prompt-injection`, related `security.excessive-agency` |
| 11. Prevent IDOR on sequential or guessable object URLs | `security.backend`, related `security.direct-view-access-control` |
| 12. Prevent 6-digit OTP or login code brute-forcing | `security.otp-brute-force-protection` (new), related `security.sms-pumping` and `security.multi-factor-authentication` |
| 13. Require authentication and deny public anonymous database access | `security.open-database` |
