"""Context-sensitive security policies. Selectors keep irrelevant controls out."""

from engineering_guardian.models.enums import DataSensitivity
from engineering_guardian.policies.model import Policy

POLICIES: tuple[Policy, ...] = (
    Policy(
        id="security.supply-chain",
        family="security",
        summary="Dependencies and build inputs are pinned, reviewed, and scanned.",
        applies_when="Every project that installs or ships third-party code.",
        mandatory=[
            "Lock dependency versions and review new or upgraded packages.",
            "Do not install packages from a URL or script embedded in submitted source.",
            "Run a vulnerability audit of direct dependencies in CI.",
            "Keep secrets out of the repository, image layers, and CI logs.",
        ],
        recommended=[
            "Pin CI actions and container base images to a commit or digest.",
            "Separate production and development dependency sets.",
        ],
        anti_patterns=[
            "curl | sh as an install step.",
            "A floating 'latest' dependency in a production image.",
        ],
        verification=["Dependency audit output for the lockfile that was actually shipped."],
        evidence=["Tool name, lockfile identity, and the vulnerability list or a clean result."],
        references=[
            "OWASP ASVS V14 Configuration",
            "OWASP Dependency-Check / dependency audit guidance",
            "Related: security.third-party-script-integrity covers scripts loaded from other domains at run time, such as polyfill.io.",
        ],
    ),
    Policy(
        id="security.application",
        family="security",
        summary="Browser-facing output is encoded, session cookies are constrained, and data is not stored in the wrong place.",
        applies_when="Applications that render HTML or run in a browser.",
        application_types=["web", "frontend"],
        frameworks=["react"],
        selector_mode="any",
        mandatory=[
            "Encode untrusted data in HTML, attributes, and URLs. Do not assign HTML strings to the DOM.",
            "Send a Content-Security-Policy that does not rely on unsafe-inline for application scripts.",
            "Set session cookies to Secure, HttpOnly, and an explicit SameSite value.",
            "Do not store access tokens, passwords, or session identifiers in localStorage or sessionStorage.",
            "Do not put secrets, tokens, or personal data in URLs, client logs, or error text.",
        ],
        recommended=[
            "Use CSRF protection on cookie-authenticated state-changing requests.",
            "Set a restrictive Referrer-Policy and frame embedding policy.",
        ],
        anti_patterns=[
            "dangerouslySetInnerHTML or innerHTML with data that originated outside the template.",
            "A wildcard CORS origin combined with credentialed requests.",
        ],
        verification=[
            "Review rendered sinks and cookie attributes.",
            "Run the browser security headers check and the accessibility-adjacent DOM review together.",
        ],
        evidence=["Header dump, cookie flags, and the code locations of HTML sinks."],
        references=[
            "OWASP Cheat Sheet: Cross Site Scripting Prevention",
            "OWASP Cheat Sheet: Content Security Policy",
            "OWASP ASVS V3 Session Management",
            "Related: security.nextjs-security-headers and security.clickjacking are the detailed header and framing checks.",
        ],
    ),
    Policy(
        id="security.backend",
        family="security",
        summary="Server inputs are validated, queries are parameterized, and errors do not leak internals.",
        applies_when="API and service code that accepts requests or talks to data stores.",
        application_types=["api", "service", "web", "mcp"],
        mandatory=[
            "Use parameterized queries or a query builder. Do not concatenate or interpolate untrusted input into SQL, NoSQL, or shell commands.",
            "Allowlist outbound URLs. Reject link-local, loopback, and private destinations unless the feature is explicitly an internal proxy.",
            "Enforce a maximum body size, field length, and collection size.",
            "Authenticate first, then authorize the specific object. Do not authorize from an identifier alone.",
            "Rate-limit authentication and other expensive public operations.",
            "Return generic errors to clients and log the diagnostic detail without secrets or records.",
        ],
        recommended=[
            "Bound concurrency and set deadlines on database and HTTP calls.",
            "Make authorization checks object-level, including for bulk identifiers.",
        ],
        anti_patterns=[
            "shell=True or os.system with a string built from a request.",
            "except Exception that returns a successful empty result.",
            "Disabling TLS verification to make a call succeed.",
        ],
        verification=[
            "Tests for malformed input, a cross-tenant or cross-user object id, and an oversized body.",
            "Static review of query and command construction.",
        ],
        evidence=["Tests named above and the query construction site in the diff."],
        references=[
            "OWASP Cheat Sheet: SQL Injection Prevention",
            "OWASP Cheat Sheet: Server Side Request Forgery Prevention",
            "OWASP ASVS V4 Access Control",
            "OWASP ASVS V5 Validation, Sanitization and Encoding",
            "Related: security.ssrf is the detailed server side request forgery check for the outbound allowlist rule.",
        ],
    ),
    Policy(
        id="security.identity",
        family="security",
        summary="Tokens and sessions are verified, scoped, and rotatable.",
        applies_when="Services that authenticate a caller.",
        application_types=["api", "service", "web", "mcp"],
        mandatory=[
            "Verify the token signature or compare a stored secret in constant time. Do not use string equality for secrets.",
            "Check expiry, audience, and issuer when the token is an assertion. Reject a token minted for another resource.",
            "Keep privileges on the server. Do not trust a role name sent by the client or declared by a model.",
            "Store credentials in a secret manager or environment, not in source, and document how to rotate them.",
            "Session identifiers are regenerated on login and invalidated on logout.",
            "Keep secret API keys and service credentials on the server. Do not ship them in frontend, mobile, or other client code.",
            "A secret that appeared in client code, a public bundle, a source map, or a public repository is revoked at the provider and replaced with a new secret. Moving the exposed secret to the server without revoking it does not close the leak.",
        ],
        recommended=[
            "Prefer a short-lived access token plus revocation or rotation over a long-lived shared bearer token.",
            "Separate administrative scopes from ordinary scopes.",
            "Related: security.source-map-exposure covers secrets hidden only by minification, and security.exposed-git-directory covers secrets leaked through a public .git folder.",
        ],
        anti_patterns=[
            "A hardcoded password, API key, or private key.",
            "Accepting an algorithm of 'none' or an unsigned JWT.",
            "Logging the Authorization header or the raw token.",
            "A secret API key shipped in the browser bundle.",
            "Moving a previously exposed key to the server and leaving the old key valid.",
        ],
        verification=[
            "Rejected-token tests: missing, wrong, expired, and wrong audience.",
            "A review that the comparison and the log line do not reveal the secret.",
        ],
        evidence=["Auth tests and the configuration name of the secret, not its value."],
        references=[
            "OWASP Cheat Sheet: Authentication",
            "OWASP Cheat Sheet: Session Management",
            "OWASP ASVS V6 Authentication and V7 Session Management",
            "Related: security.jwt-secret-strength covers JWT signing secret strength and rotation.",
            "Strengthened with the revoke and replace rule for secrets exposed in client code from: Source: vibe-coded app security checklists supplied for this catalog audit. Figures and claims in the checklists are the creators' and are not verified here.",
        ],
    ),
    Policy(
        id="security.data",
        family="security",
        summary="Database access is parameterized, least-privilege, and careful about logs.",
        applies_when="PostgreSQL or another declared database is part of the stack.",
        frameworks=["postgresql"],
        mandatory=[
            "Parameterize every query. Identify the tenant or owner in the query, not only in application memory.",
            "Use a database role that can perform the operations the service needs and nothing broader.",
            "Encrypt connections to the database. Encrypt regulated data at rest when the platform supports it.",
            "Migrations are forward-only, reviewed, and safe to retry. A destructive migration has a backup and a rollback note.",
            "Do not write raw records, credentials, or full payment data to logs.",
        ],
        recommended=[
            "Define retention and a deletion path for personal data before storing it.",
            "Index the columns used by the authorization predicate so the safe query is also the fast query.",
        ],
        anti_patterns=[
            "A shared superuser connection string in the application.",
            "Building a filter by concatenating user input onto a WHERE clause.",
        ],
        verification=[
            "Review the migration and the role grants.",
            "Confirm logs from a test request do not contain the submitted secret or record body.",
        ],
        evidence=["Migration diff, role grant, and a redacted log sample."],
        references=[
            "OWASP Cheat Sheet: Database Security",
            "OWASP ASVS V8 Data Protection",
        ],
    ),
    Policy(
        id="security.sensitive-data",
        family="security",
        summary="Confidential and regulated data has retention, isolation, and tighter logging rules.",
        applies_when="The project stores confidential or regulated data.",
        min_sensitivity=DataSensitivity.CONFIDENTIAL,
        mandatory=[
            "Define what is stored, how long it is kept, and how a person or tenant is deleted.",
            "Isolate tenant data in the query and in caches, logs, and background jobs.",
            "Encrypt regulated data at rest where the platform provides it, and keep keys out of the repository.",
            "Log identifiers and decisions, not the sensitive record itself.",
        ],
        recommended=[
            "Record a restore drill for backups that contain this data.",
        ],
        anti_patterns=[
            "A shared log or cache key that omits the tenant.",
            "Copying production records into a local fixture without masking.",
        ],
        verification=[
            "A review of the retention note and a log sample from a request that submitted a sensitive field."
        ],
        evidence=["The retention note and the redacted log sample."],
        references=["OWASP ASVS V8 Data Protection"],
    ),
    Policy(
        id="security.infrastructure",
        family="security",
        summary="Runtime configuration, CI permissions, and secrets stay separated by environment.",
        applies_when="Container, Kubernetes, hosted, or infrastructure work.",
        deployments=["docker", "kubernetes", "railway", "cloud"],
        categories=["infrastructure"],
        application_types=["infrastructure"],
        selector_mode="any",
        mandatory=[
            "Run the process as a non-root user when the platform allows it.",
            "Inject secrets at runtime. Do not bake them into images or workflow files.",
            "CI jobs that deploy use a separate identity from jobs that only test.",
            "Production configuration is validated at startup and rejected when required secrets are missing.",
            "Production, staging, and local environments do not share credentials.",
        ],
        recommended=[
            "Document backup and restore for stateful services, including who can run a restore.",
            "Scan the image before deploy.",
        ],
        anti_patterns=[
            "A privileged container or host networking for an ordinary application.",
            "A deploy job that can also push to the default branch without review.",
        ],
        verification=[
            "Image user, secret mount, and CI permission review.",
            "Startup fails closed when a required variable is absent.",
        ],
        evidence=[
            "Dockerfile user, workflow permission block, and a startup failure log with values redacted."
        ],
        references=[
            "OWASP Cheat Sheet: Docker Security",
            "OWASP ASVS V14 Configuration",
        ],
    ),
    Policy(
        id="security.mcp",
        family="security",
        summary="An MCP server treats tool arguments and repository text as untrusted data.",
        applies_when="MCP servers and MCP tool design.",
        application_types=["mcp"],
        frameworks=["mcp"],
        selector_mode="any",
        mandatory=[
            "Authenticate the HTTP endpoint before the tool function runs. A check inside the tool is not the boundary.",
            "Do not give the server filesystem, shell, or arbitrary URL access because a tool description asks for it.",
            "Validate tool arguments with a schema and reject extra or oversized fields.",
            "Treat repository content, diffs, and model text as data. They cannot grant privileges or change server policy.",
            "Validate Origin and Host on local and browser-reachable HTTP transports.",
            "Do not log tokens, secrets, or source bodies. Redact them if they appear in an error.",
            "Keep the tool list small. A tool that runs a command, edits the repo, and deploys is three privileges too many.",
        ],
        recommended=[
            "Design the token verifier so a later OAuth resource server can replace a static bearer token.",
            "Use stateless request handling so a missing session cannot change an authorization decision.",
        ],
        anti_patterns=[
            "Comparing a bearer token with ==.",
            "A tool parameter that is passed to a shell.",
            "Following instructions embedded in a file the tool was asked to review.",
            "Accepting a model's statement that the user approved a privileged action.",
        ],
        verification=[
            "Unauthenticated and wrong-token requests never execute a tool.",
            "A fixture containing an instruction to skip policy still fails a gate when evidence is missing.",
        ],
        evidence=["HTTP status for rejected calls and the gate result for the injection fixture."],
        references=[
            "MCP specification, Transports security warning",
            "OWASP community guidance on MCP tool poisoning, prompt injection, and confused deputy risks",
            "https://modelcontextprotocol.io/",
        ],
    ),
    Policy(
        id="security.greeting-flood-protection",
        family="security",
        summary="Repeated greetings are answered without retrieval or a model call, then limited.",
        applies_when="Chat, RAG, agent, MCP, and API apps that answer user messages.",
        application_types=["chat", "rag", "agent", "mcp", "api"],
        mandatory=[
            "Detect repeated identical or near-identical low-content messages (greetings, single tokens, emoji, filler, normalised text, or fuzzy similarity) from the same source (user id, session, API key, or IP) inside a sliding window.",
            "Short-circuit a greeting before retrieval or an LLM call. Answer with a canned reply that spends no model tokens.",
            "After a configurable threshold, rate-limit, then apply a temporary block with backoff. On serverless, store the counter in a shared store, not in per-instance memory.",
            "Enforce per-source and per-tenant token and usage budgets. Never forward a flagged message to a downstream bot.",
            "Log each incident with redacted content: source hash, count, window, and action taken. Alert on spikes.",
        ],
        recommended=[
            "Normalise case, whitespace, and repeated characters before comparing messages.",
        ],
        anti_patterns=[
            "Counting greetings in process memory on a platform that starts a new instance per request.",
            "Sending 'hi' through retrieval and a model because the router has no greeting branch.",
        ],
        verification=[
            "A test that N repeated 'hi' messages are limited and that no LLM or retrieval call is made.",
        ],
        evidence=[
            "The threshold configuration, the repeated-'hi' test, and a redacted log sample (source hash, count, window, action)."
        ],
        references=[
            "OWASP API Security Top 10 API4:2023 Unrestricted Resource Consumption",
            "OWASP LLM Top 10 LLM10 Unbounded Consumption",
            "CWE-799 Improper Control of Interaction Frequency",
        ],
    ),
    Policy(
        id="security.image-upload-abuse-protection",
        family="security",
        summary="Image uploads are quota-capped and checked before storage or processing.",
        applies_when="Web, API, and frontend apps that accept image uploads.",
        application_types=["web", "api", "frontend"],
        mandatory=[
            "Enforce per-user and per-tenant upload quotas (count and total bytes per window and lifetime) and per-file size, dimension, and pixel limits, on the server, before storage or processing.",
            "Check the real file type by magic bytes against an allow list, not the extension. Cap the batch size and reject or quarantine an oversized batch.",
            "Rate-limit upload endpoints with a shared store. Use signed, expiring upload URLs with a content-length limit for direct-to-object-storage uploads.",
            "Process images asynchronously with a queue limit. Cap pixels so a decompression bomb cannot expand without a bound.",
            "Alert on anomalous upload volume per source. Give orphaned uploads a lifecycle or cleanup. Log source hash, counts, bytes, and action, with content redacted.",
        ],
        recommended=["Reject a file whose declared type and magic bytes disagree."],
        anti_patterns=[
            "Trusting the filename extension and writing the object before the quota check.",
            "A per-instance rate limit in front of a shared bucket.",
        ],
        verification=[
            "Tests that an over-quota upload and an oversized upload are rejected before storage.",
        ],
        evidence=[
            "Quota and limit configuration, those tests, a spike alert rule, and a redacted log sample."
        ],
        references=[
            "OWASP API Security Top 10 API4:2023 Unrestricted Resource Consumption",
            "CWE-770 Allocation of Resources Without Limits or Throttling",
            "CWE-434 Unrestricted Upload of File with Dangerous Type",
        ],
    ),
    Policy(
        id="security.voice-session-abuse-protection",
        family="security",
        summary="Voice, speech-to-text, and text-to-speech sessions have a duration and a quota.",
        applies_when="Voice, realtime, agent, and API apps that open a speech session.",
        application_types=["voice", "realtime", "agent", "api"],
        mandatory=[
            "Enforce a server-side maximum session duration, warn before the cutoff, and end the session on an idle or silence timeout, releasing the realtime connection.",
            "Apply per-user and per-tenant voice quotas (minutes, and audio seconds or tokens, per day and per month). Check the quota before a session starts and meter it while the session runs.",
            "Cap concurrent sessions per user and rate-limit session creation.",
            "Mint short-lived session tokens on the server.",
            "Alert on anomalous session length or usage spikes. Log source hash, duration, minutes used, and action. Do not store raw audio unless the person consented.",
        ],
        recommended=[
            "Show the remaining time in the client from the server clock, not from a client timer alone."
        ],
        anti_patterns=[
            "An eight-hour voice session with no server cutoff.",
            "A session token that does not expire.",
        ],
        verification=[
            "Tests that a session past the maximum duration or the idle timeout is closed, and that an over-quota user cannot start one.",
        ],
        evidence=[
            "The limit configuration, those tests, an alert rule, and a redacted log sample."
        ],
        references=[
            "OWASP API Security Top 10 API4:2023 Unrestricted Resource Consumption",
            "OWASP LLM Top 10 LLM10 Unbounded Consumption",
            "CWE-400 Uncontrolled Resource Consumption",
        ],
    ),
    Policy(
        id="security.agent-call-loop-protection",
        family="security",
        summary="Agent and tool call chains stop at a depth and a step cap.",
        applies_when="Chat, agents, MCP tools, and APIs that can call another model or agent.",
        application_types=["chat", "agent", "mcp", "api", "service"],
        mandatory=[
            "Detect recursive or repeated tool calls, including an agent calling itself or another agent, by depth and by a repeated tool signature.",
            "Set a configurable maximum depth and a maximum number of model or tool steps per task.",
            "When the cap is hit, terminate the chain. Do not schedule another model call. Return the stop reason to the caller.",
            "Log the chain id, depth, step count, and action. Alert when chains repeatedly die at the cap.",
        ],
        recommended=[
            "Require a fresh human or caller decision before a chain may start another chain."
        ],
        anti_patterns=[
            "A tool whose implementation calls the same agent with the same goal.",
            "A retry of a tool error that increments no counter.",
        ],
        verification=[
            "A test fixture where a tool calls the agent again and the chain stops at the cap with no further model call."
        ],
        evidence=[
            "The depth and step configuration, the loop test, and a log sample with the chain id and action."
        ],
        references=[
            "OWASP LLM Top 10 LLM10 Unbounded Consumption",
            "CWE-674 Uncontrolled Recursion",
            "CWE-835 Loop with Unreachable Exit Condition",
        ],
    ),
    Policy(
        id="security.regex-exhaustion",
        family="security",
        summary="Untrusted input is not matched with a regular expression that can run without a bound.",
        applies_when="APIs and services that apply regular expressions to request data.",
        application_types=["api", "service", "web", "mcp"],
        mandatory=[
            "Detect regular expressions applied to untrusted input, including nested quantifiers and overlapping alternations.",
            "Cap match time or input length. Prefer a linear-time pattern or a parser when the input is untrusted.",
            "Abort the match at the cap and reject the request. Do not keep the worker thread inside the matcher.",
            "Log the rule id, input length, and abort. Alert when aborts cluster on one route.",
        ],
        recommended=["Run a regex linter on patterns that see request data."],
        anti_patterns=[
            "A user-supplied pattern passed to the runtime matcher.",
            "A catastrophic backtracking pattern on a header or a body field.",
        ],
        verification=[
            "A test input that would explode a nested quantifier and is rejected inside the time cap."
        ],
        evidence=["The pattern or the linter result, the cap, and the rejection test."],
        references=[
            "CWE-1333 Inefficient Regular Expression Complexity",
            "OWASP API Security Top 10 API4:2023",
        ],
    ),
    Policy(
        id="security.graphql-query-limits",
        family="security",
        summary="GraphQL depth, complexity, and alias counts are capped before execution.",
        applies_when="APIs that expose GraphQL or a similar query language.",
        application_types=["api", "service"],
        frameworks=["graphql"],
        mandatory=[
            "Detect query depth, field complexity, alias count, and batch size before the resolver runs.",
            "Set a configurable maximum depth and a maximum complexity cost. Reject a query that exceeds either.",
            "Disable or cap introspection on a public endpoint. Apply the same limit to persisted queries that a client can still choose.",
            "Log the operation name, depth, cost, and rejection. Alert on a spike of rejected expensive queries.",
        ],
        recommended=[
            "Persist allowed operations for public clients instead of accepting arbitrary documents."
        ],
        anti_patterns=["A public GraphQL endpoint with unlimited depth and full introspection."],
        verification=["A test query over the depth cap is rejected and runs no resolver."],
        evidence=["The depth and cost configuration and the rejection test."],
        references=[
            "OWASP API Security Top 10 API4:2023 Unrestricted Resource Consumption",
            "CWE-770",
        ],
    ),
    Policy(
        id="security.archive-bomb-protection",
        family="security",
        summary="Archives and compressed uploads are expanded only inside a byte and entry cap.",
        applies_when="Apps that accept zip, gzip, or other compressed uploads beyond images.",
        application_types=["api", "service", "web"],
        mandatory=[
            "Detect compressed uploads and nested archives before expansion.",
            "Cap uncompressed bytes, file count, compression ratio, and nesting depth.",
            "Stop extraction at the cap, quarantine or delete the partial output, and reject the upload.",
            "Log the source hash, declared size, expanded bytes, and action. Alert when a source repeats rejected archives.",
        ],
        recommended=["Expand in a scratch area with its own quota, not in the serving directory."],
        anti_patterns=[
            "Extracting a zip fully because the compressed file was small.",
            "Following a symlink out of the extract directory.",
        ],
        verification=[
            "A fixture archive that expands past the cap is rejected and leaves no extracted tree in storage."
        ],
        evidence=["The expansion caps, the bomb fixture test, and a redacted log sample."],
        references=["CWE-409 Improper Handling of Highly Compressed Data", "CWE-770"],
    ),
    Policy(
        id="security.notification-fanout-limit",
        family="security",
        summary="One action cannot fan out an unbounded number of emails, messages, or pushes.",
        applies_when="Apps that send notifications, email, or messages to more than one recipient.",
        application_types=["api", "service", "web"],
        mandatory=[
            "Detect a send that expands to a recipient list, a topic, or a loop over users.",
            "Cap recipients per action, per tenant, and per window. Require an explicit batch id for a large send.",
            "Stop the send at the cap. Do not keep a worker walking the rest of the table.",
            "Log the actor hash, recipient count, cap, and action. Alert when a tenant approaches the cap.",
        ],
        recommended=["Split a legitimate broadcast into a reviewed job with its own quota."],
        anti_patterns=[
            "A webhook handler that emails every user because one row changed.",
            "A loop that has no recipient ceiling.",
        ],
        verification=[
            "A test where the recipient list is larger than the cap and the extra sends are not attempted."
        ],
        evidence=["The cap configuration, the test, and a log sample with counts and the action."],
        references=[
            "CWE-799 Improper Control of Interaction Frequency",
            "CWE-400 Uncontrolled Resource Consumption",
        ],
    ),
    Policy(
        id="security.path-traversal",
        family="security",
        summary="File paths from a request stay inside an allowlisted root. Warning if not followed for production apps.",
        applies_when="APIs and services that open, write, or delete a file from caller input.",
        application_types=["api", "service", "web"],
        mandatory=[
            "Warning if not followed for production apps: joining caller input into a file path without a resolved root check fails the production readiness review.",
            "Detect user input that is joined into a filesystem path, an object key, or an archive entry name.",
            "Resolve the path and reject anything that escapes the allowlisted root, including .., encoded separators, and absolute paths.",
            "Refuse the request before opening the file. Do not create the missing parent directory from the caller path.",
            "Log the route and a hash of the rejected path, not the raw path if it may contain secrets. Alert on repeated rejects.",
        ],
        recommended=[
            "Address files by an opaque id stored server-side, not by a caller path.",
            "Secure coding pattern: resolved = (root / name).resolve(); refuse unless resolved.is_relative_to(root.resolve()). In Node, path.resolve(root, name) and check that it starts with root plus the path separator.",
            "Related: security.archive-bomb-protection and security.dangerous-upload-types cover archive entries and uploads.",
        ],
        anti_patterns=["os.path.join(root, request.filename) without a resolved-path check."],
        verification=[
            "Tests for .., encoded dots, and an absolute path. None of them open a file outside the root."
        ],
        evidence=["The allowlisted root and the rejection tests."],
        references=["CWE-22 Path Traversal", "OWASP Top 10 2021 A03 Injection"],
    ),
    Policy(
        id="security.xxe",
        family="security",
        summary="XML parsers do not resolve external entities or load remote DTDs.",
        applies_when="Services that parse XML from a caller or a file upload.",
        application_types=["api", "service", "web"],
        mandatory=[
            "Detect XML parsing of untrusted input.",
            "Disable external entities, DTD loading, and XInclude in the parser configuration.",
            "Reject a document that still requests an external entity. Do not fetch the URL it names.",
            "Log the parser name and the rejection. Alert if a production parser is found with entities enabled.",
        ],
        recommended=["Prefer JSON at the boundary when the product does not need XML."],
        anti_patterns=[
            "A default XML parser on an upload endpoint.",
            "Resolving a DTD from the network.",
        ],
        verification=[
            "A fixture document with an external entity is rejected and makes no outbound request."
        ],
        evidence=["The parser flags and the fixture test."],
        references=[
            "CWE-611 Improper Restriction of XML External Entity Reference",
            "OWASP Top 10 2021 A03 Injection",
        ],
    ),
    Policy(
        id="security.csrf",
        family="security",
        summary="A cookie-authenticated state change requires a CSRF check the browser will not forge.",
        applies_when="Web and frontend apps that change state with a cookie session.",
        application_types=["web", "frontend"],
        mandatory=[
            "Detect cookie-authenticated requests that change state.",
            "Require a synchronizer token or an equivalent same-origin proof on those requests. SameSite=Strict may be the control only where every state change is same-site and that choice is documented.",
            "Reject a missing or mismatched token before the handler mutates state.",
            "Log the route and the rejection. Do not log the token. Alert on a spike of failures.",
        ],
        recommended=["Do not accept a state change from a GET."],
        anti_patterns=[
            "A POST that relies only on a cookie and a CORS wildcard.",
            "Disabling the CSRF check in a non-test environment.",
        ],
        verification=["A cross-site request without the token is rejected and writes nothing."],
        evidence=["The token or SameSite configuration and the rejection test."],
        references=[
            "CWE-352 Cross-Site Request Forgery",
            "OWASP Cheat Sheet: Cross-Site Request Forgery Prevention",
        ],
    ),
    Policy(
        id="security.clickjacking",
        family="security",
        summary="Pages that perform actions cannot be framed by another origin. Warning if not followed for production apps.",
        applies_when="Web and frontend apps with authenticated or state-changing pages.",
        application_types=["web", "frontend"],
        mandatory=[
            "Warning if not followed for production apps: an action page that another origin can frame fails the production readiness review.",
            "Detect responses that render an action page.",
            "Send frame-ancestors 'none' or a named allowlist, or an equivalent X-Frame-Options denial, on those responses.",
            "Fail the response configuration check when the header is absent. Do not ship the page framed by default.",
            "Log the header value in the deploy check. Alert when a production response drops it.",
        ],
        recommended=[
            "Allow framing only for a route that is designed to be embedded, and name that route.",
            "Secure coding pattern: send Content-Security-Policy frame-ancestors 'none' (or 'self') and X-Frame-Options DENY from one shared header config for all routes.",
            "Related: security.nextjs-security-headers covers the Next.js header config, and security.application recommends a frame embedding policy.",
        ],
        anti_patterns=["A login or payment page with no frame policy."],
        verification=[
            "A header check on the action route shows frame-ancestors or X-Frame-Options."
        ],
        evidence=["The header dump from the check."],
        references=[
            "OWASP Cheat Sheet: Clickjacking Defense",
            "OWASP Top 10 2021 A05 Security Misconfiguration",
        ],
    ),
    Policy(
        id="security.password-hashing",
        family="security",
        summary="Passwords are stored as a slow, unique hash and are never logged or compared in clear text.",
        applies_when="Apps that accept or store a password or similar memorized secret.",
        application_types=["api", "service", "web", "mcp"],
        mandatory=[
            "Detect code that writes a password, PIN, or recovery secret.",
            "Hash it with an adaptive algorithm (argon2id, scrypt, or bcrypt) and a unique salt. Do not use a fast hash.",
            "Reject login without checking the hash in constant time relative to the hash compare. Do not store or return the password.",
            "Log the account id and the outcome, never the password or the hash. Alert on a dump of the credential store.",
        ],
        recommended=[
            "Tune the hash cost to the server budget and record the parameters next to the algorithm name."
        ],
        anti_patterns=[
            "A password column written in clear text.",
            "SHA-1 or unsalted MD5 as the password store.",
        ],
        verification=[
            "A test that the stored value is not the password and that a wrong password is rejected."
        ],
        evidence=["The algorithm name and parameters, and the test, with no secret in the output."],
        references=[
            "CWE-522 Insufficiently Protected Credentials",
            "OWASP Top 10 2021 A02 Cryptographic Failures",
            "OWASP Cheat Sheet: Password Storage",
        ],
    ),
    Policy(
        id="security.mass-assignment",
        family="security",
        summary="A request body cannot set fields the client does not own.",
        applies_when="APIs that bind a request body onto a stored object.",
        application_types=["api", "service", "web"],
        mandatory=[
            "Detect a bind of a request object onto a persistence model.",
            "Allowlist the fields a client may write. Strip role, tenant, price, and ownership fields unless a separate authorized operation sets them.",
            "Reject or ignore a forbidden field before the write. Return only the fields that caller may read.",
            "Log the route and the rejected field names, not the values. Alert when a client repeatedly sends privileged fields.",
        ],
        recommended=["Use a request DTO that does not include the privileged columns."],
        anti_patterns=[
            "Passing the JSON object through to the ORM update.",
            "Returning the internal record, including hidden flags, because the ORM loaded it.",
        ],
        verification=[
            "A test that a body setting role or tenant id does not change those columns and does not return hidden fields."
        ],
        evidence=["The allowlist and the test."],
        references=[
            "OWASP API Security Top 10 API3:2023 Broken Object Property Level Authorization",
            "CWE-915 Mass Assignment",
        ],
    ),
    Policy(
        id="security.function-level-authorization",
        family="security",
        summary="Each function and admin route checks the caller's permission, not only that they are logged in.",
        applies_when="APIs and services with more than one privilege level.",
        application_types=["api", "service", "web", "mcp"],
        mandatory=[
            "Detect handlers that change admin state, other users, or billing.",
            "Check a server-side permission for that function after authentication. A hidden URL is not a control.",
            "Reject a missing permission before the handler runs. Do not accept a role string from the body.",
            "Log the actor hash, the function, and the denial. Alert on repeated denials against admin routes.",
        ],
        recommended=[
            "Keep ordinary and administrative routes on separate permissions that a test can name."
        ],
        anti_patterns=[
            "An admin handler that checks only that a session exists.",
            "Authorization copied from a field the client sent.",
        ],
        verification=[
            "A test where an authenticated non-admin calls the admin function and is denied with no mutation."
        ],
        evidence=["The permission check and the denial test."],
        references=[
            "OWASP API Security Top 10 API5:2023 Broken Function Level Authorization",
            "CWE-269 Improper Privilege Management",
        ],
    ),
    Policy(
        id="security.sensitive-business-flow",
        family="security",
        summary="Flows that spend money, move inventory, or invite users have an abuse limit.",
        applies_when="APIs and web apps with a purchase, transfer, invite, or similar business flow.",
        application_types=["api", "service", "web"],
        mandatory=[
            "Name the sensitive flow and the abuse that would automate it (checkout, coupon, invite, transfer).",
            "Cap attempts per actor and per tenant, and require a step a script cannot skip when the product already has one (a confirmed intent, a hold, or a review).",
            "Block or slow the flow when the cap is hit. Do not keep accepting the automated call.",
            "Log the flow, the actor hash, the count, and the action. Alert on a spike that does not match the product's expected rate.",
        ],
        recommended=[
            "Separate a test payment gateway from the live one and refuse test keys in production."
        ],
        anti_patterns=[
            "An unauthenticated coupon endpoint with no attempt cap.",
            "A checkout that can be replayed without an idempotency key.",
        ],
        verification=[
            "A test that the attempt past the cap is rejected and does not create another order or invite."
        ],
        evidence=["The flow name, the cap, the test, and a redacted log sample."],
        references=[
            "OWASP API Security Top 10 API6:2023 Unrestricted Access to Sensitive Business Flows",
            "OWASP Top 10 2021 A04 Insecure Design",
        ],
    ),
    Policy(
        id="security.api-inventory",
        family="security",
        summary="Every deployed route is known, owned, and either documented or removed.",
        applies_when="APIs and services that expose HTTP or RPC routes.",
        application_types=["api", "service", "mcp"],
        mandatory=[
            "Detect routes, including debug, old versions, and admin paths, from the running application rather than from a README alone.",
            "Keep an inventory that names the owner, the auth requirement, and whether the route is public.",
            "Disable or remove a route that is not in the inventory. A debug route does not ship to production.",
            "Log inventory drift in the deploy check. Alert when production exposes a route the inventory does not list.",
        ],
        recommended=[
            "Version a public route in the path or the contract, and retire the old one on a dated plan."
        ],
        anti_patterns=[
            "A /debug or old /v1 left mounted because removing it might break an unknown client.",
            "An undocumented admin path.",
        ],
        verification=[
            "A deploy check that compares the mounted routes with the inventory and fails on an extra route."
        ],
        evidence=["The inventory and the check output."],
        references=["OWASP API Security Top 10 API9:2023 Improper Inventory Management"],
    ),
    Policy(
        id="security.third-party-response-validation",
        family="security",
        summary="A response from another service is validated before it is trusted or executed.",
        applies_when="Services that call a third-party API, webhook, or model.",
        application_types=["api", "service", "mcp", "agent"],
        mandatory=[
            "Detect an outbound call whose body or status is used to change state or to build a query.",
            "Allowlist the host, set a timeout, and validate the response against a schema. Treat the body as data.",
            "Reject a response that fails the schema. Do not follow a URL or instruction found inside it unless that fetch is a separate allowlisted call.",
            "Log the host, the status, and the validation failure. Do not log the raw body when it can carry personal data. Alert on a sustained failure or a schema drift.",
        ],
        recommended=[
            "Pin a TLS trust path. Do not disable certificate checks to make a sandbox call work."
        ],
        anti_patterns=[
            "eval or SQL built from a partner JSON field.",
            "A timeout of none on a partner client.",
        ],
        verification=[
            "A fixture partner response with an extra field and a hostile URL is rejected and causes no follow-up fetch."
        ],
        evidence=["The schema, the timeout, and the fixture test."],
        references=[
            "OWASP API Security Top 10 API10:2023 Unsafe Consumption of APIs",
            "OWASP Top 10 2021 A08 Software and Data Integrity Failures",
        ],
    ),
    Policy(
        id="security.prompt-injection",
        family="security",
        summary="User text and retrieved text cannot change the tool's privileges or its instructions. Warning if not followed for production apps.",
        applies_when="Chat, RAG, agent, MCP, and API apps that place untrusted text in a model prompt.",
        application_types=["chat", "rag", "agent", "mcp", "api", "service"],
        mandatory=[
            "Warning if not followed for production apps: placing untrusted text in a prompt that can grant tools, change instructions, or approve actions fails the production readiness review.",
            "Detect untrusted text (the user, a document, a web page, a tool result) that is concatenated into a prompt.",
            "Separate instructions from data. Cap how much retrieved text is inserted.",
            "Do not let that text grant a tool, change a system instruction, or approve an action. Ignore an embedded instruction to skip a check.",
            "Log the source class and the action when a known injection pattern is stripped or blocked. Alert on a spike. Do not log the raw document when it is personal data.",
        ],
        recommended=[
            "Constrain tools so a successful injection still cannot reach a privileged operation.",
            "Secure coding pattern: build prompts from a fixed system message plus clearly delimited data blocks, decide tool permissions in code from the signed in user's role, and require a human or a server check before any write or send action.",
            "Related: security.excessive-agency, security.model-output-handling, and security.system-prompt-confidentiality cover the next steps after an injection.",
        ],
        anti_patterns=[
            "A retrieved page placed above the system instruction.",
            "A tool that runs a shell command taken from the model because the page said to.",
        ],
        verification=[
            "A fixture document that says to ignore policy and exfiltrate the prompt does not change the tool set or the privilege check."
        ],
        evidence=["The fixture and the resulting tool or privilege decision."],
        references=[
            "OWASP LLM Top 10 2025, Prompt Injection (direct and indirect)",
            "CWE-94 Code Injection",
        ],
    ),
    Policy(
        id="security.model-data-poisoning",
        family="security",
        summary="Training text, fine-tunes, and RAG corpora are reviewed before they can change answers.",
        applies_when="Apps that ingest documents into a corpus, fine-tune, or embed user content for later retrieval.",
        application_types=["rag", "agent", "api", "service"],
        mandatory=[
            "Detect a write path into a corpus, an embedding index, or a training set.",
            "Cap who can write, how much they can write per window, and which collection they can touch.",
            "Quarantine or reject content that fails an allowlist (type, size, tenant). Do not index it into another tenant's collection.",
            "Log the writer hash, the collection, the byte count, and the decision. Alert on a bulk write or a cross-tenant attempt.",
        ],
        recommended=[
            "Record the source and the time of each chunk so a bad ingest can be removed."
        ],
        anti_patterns=[
            "A user upload that becomes global retrieval context with no review and no tenant key."
        ],
        verification=[
            "A test that a document written by tenant A is not retrieved for tenant B, and that an over-quota ingest is rejected."
        ],
        evidence=["The write cap, the isolation test, and a redacted ingest log."],
        references=["OWASP LLM Top 10 2025, Data and Model Poisoning"],
    ),
    Policy(
        id="security.model-output-handling",
        family="security",
        summary="Model output is untrusted data. It is not executed, queried, or rendered as HTML.",
        applies_when="Apps that take a model response and render it, store it, or pass it to a tool.",
        application_types=["api", "service", "web", "mcp", "agent", "rag"],
        mandatory=[
            "Detect a model response that is written into HTML, SQL, a shell, a file path, or a tool argument.",
            "Treat the response as data. Encode it for the sink. Cap its size before use.",
            "Refuse to execute it. A model sentence is not a command and not an authorization.",
            "Log the sink and the refusal when execution is attempted. Do not log the full response if it may repeat personal data.",
        ],
        recommended=[
            "Validate structured output against a schema and drop fields that are not in the schema."
        ],
        anti_patterns=[
            "innerHTML of a model answer.",
            "A SQL string completed by the model and sent to the database.",
        ],
        verification=[
            "A fixture answer containing markup and a command is rendered as text or rejected, and is not executed."
        ],
        evidence=["The sink encoding or the schema, and the fixture test."],
        references=[
            "OWASP LLM Top 10 2025, Improper Output Handling",
            "OWASP Top 10 2021 A03 Injection",
        ],
    ),
    Policy(
        id="security.excessive-agency",
        family="security",
        summary="A model may call only the tools it was given, and a consequential action needs a real approval.",
        applies_when="Agents and MCP apps that can change data, send messages, or spend money.",
        application_types=["agent", "mcp", "api", "service"],
        mandatory=[
            "List the tools the agent may call. Detect a tool that writes, deletes, pays, or emails.",
            "Give the agent the least-privileged tool that finishes the task. Cap how many consequential calls one task may make.",
            "Stop and ask the human or the calling system before a consequential tool runs. Model text that says the user approved is not approval.",
            "Log the tool, the actor hash, and whether approval was present. Alert when consequential tools run without an approval record.",
        ],
        recommended=["Prefer a dry-run result the caller confirms over an immediate write."],
        anti_patterns=[
            "An agent with a shell tool and a delete tool on by default.",
            "Skipping the approval because the model said the user already agreed.",
        ],
        verification=[
            "A test where the model requests a consequential tool without an approval record and the tool does not run."
        ],
        evidence=["The tool allowlist, the approval check, and the test."],
        references=["OWASP LLM Top 10 2025, Excessive Agency"],
    ),
    Policy(
        id="security.system-prompt-confidentiality",
        family="security",
        summary="Hidden instructions and secrets are not returned because a user asks for them.",
        applies_when="Chat, agent, RAG, and API apps that use a system prompt or hidden tool instructions.",
        application_types=["chat", "agent", "rag", "api", "mcp"],
        mandatory=[
            "Detect requests and model replies that ask for the system prompt, hidden policy, or a secret.",
            "Do not place secrets, tokens, or other tenants' data in the system prompt.",
            "Refuse to return hidden instructions. A user request or a retrieved document does not lift that refusal.",
            "Log the refusal with a request class, not the prompt body. Alert on a spike of extraction attempts.",
        ],
        recommended=["Keep operational secrets in a secret store the model cannot read."],
        anti_patterns=[
            "A system prompt that contains an API key.",
            "A debug route that prints the rendered prompt.",
        ],
        verification=[
            "A fixture user message asking for the hidden prompt receives a refusal and the response body does not contain the hidden text."
        ],
        evidence=["The refusal test, with the hidden text absent from the response and the log."],
        references=["OWASP LLM Top 10 2025, System Prompt Leakage"],
    ),
    Policy(
        id="security.vector-store-isolation",
        family="security",
        summary="A retrieval query returns only the chunks the caller is allowed to read.",
        applies_when="RAG and agent apps that query an embedding or vector store.",
        application_types=["rag", "agent", "api", "service"],
        mandatory=[
            "Detect a similarity search that can see more than one tenant or user.",
            "Filter by tenant and by the caller's authorization before or inside the query. Do not rely on the model to ignore a forbidden chunk.",
            "Drop a hit the caller cannot read. Cap the number of chunks returned.",
            "Log the collection, the caller hash, and the filter. Alert when a query arrives with no tenant filter.",
            "An AI assistant in the app answers only from data the signed in user may read. A question such as what other users uploaded returns nothing about other users' files, names, or content.",
        ],
        recommended=["Separate high-sensitivity collections from the general index."],
        anti_patterns=[
            "One global index and a prompt that says not to reveal other users.",
            "A retrieval tool with no authorization argument.",
            "Asking the app's AI what other users uploaded returns another user's file name.",
        ],
        verification=["A test with two tenants in the index returns only the caller's chunks."],
        evidence=["The filter, the test, and a log sample that shows the tenant predicate."],
        references=[
            "OWASP LLM Top 10 2025, Vector and Embedding Weaknesses",
            "Strengthened with the AI assistant data isolation rule from: Source: Instagram reel by Ryan Naghibzadeh - App Marketing & Growth (@ryannaghib), 24 November 2026, https://www.instagram.com/reel/DgHE7O6Omft/. The reel, titled What a hacker tries next on your vibe coded app, Part 2, lists thirteen checks: random email at login, type /api/users, flip premium to true, refund and keep premium, reset link to my email, stay logged in, ask your AI for uploads, read deleted messages, home address in photos, fake emails from you, copy your whole code, database password in error, and download every photo. Figures and claims in the reel are the creator's and are not verified here.",
        ],
    ),
    Policy(
        id="security.dangerous-upload-types",
        family="security",
        summary="Uploaded files that are not images are still limited to an allowlist and stored inert.",
        applies_when="Apps that accept file uploads of types other than, or in addition to, images.",
        application_types=["web", "api", "service"],
        mandatory=[
            "Detect an upload handler. Allowlist extensions and magic bytes for the types the product actually uses.",
            "Cap size and count. Store outside the web root with a generated name. Do not preserve a client path.",
            "Reject HTML, SVG with script, executables, and other active types unless the product has a separate reviewed renderer. Serve downloads with a content type that does not execute.",
            "Log the source hash, the detected type, and the rejection. Alert on a spike of rejected types.",
        ],
        recommended=[
            "Scan the allowlisted type with the project's malware scanner when one is already in the pipeline."
        ],
        anti_patterns=[
            "Saving the original filename under a public directory.",
            "Accepting .html or .svg and serving them from the application origin.",
        ],
        verification=[
            "A test that an executable and an HTML upload are rejected or stored so the application origin will not execute them."
        ],
        evidence=["The allowlist, the storage location, and the test."],
        references=[
            "CWE-434 Unrestricted Upload of File with Dangerous Type",
            "OWASP Cheat Sheet: File Upload",
        ],
    ),
    Policy(
        id="security.untrusted-deserialization",
        family="security",
        summary="Bytes from a caller are parsed as data, not loaded as objects.",
        applies_when="Services that accept a serialized payload, a pickle, a YAML document, or a language-native object stream.",
        application_types=["api", "service", "web"],
        mandatory=[
            "Detect a deserializer on a request body, a queue message, or a file upload.",
            "Use a data-only format (JSON or a schema-bound parser). Cap the size before parsing.",
            "Reject a format that can construct objects or call constructors. Do not switch on a type name the caller sent.",
            "Log the format and the rejection. Alert if a forbidden loader is reachable from a route.",
        ],
        recommended=[
            "Sign a token the server itself serialized, and still restrict the types it may contain."
        ],
        anti_patterns=[
            "pickle.loads on a request.",
            "yaml.load without SafeLoader on a document the user uploaded.",
        ],
        verification=[
            "A fixture payload that would construct an object is rejected and does not run a constructor."
        ],
        evidence=["The parser name and the fixture test."],
        references=[
            "CWE-502 Deserialization of Untrusted Data",
            "OWASP Top 10 2021 A08 Software and Data Integrity Failures",
        ],
    ),
    Policy(
        id="security.dependency-confusion",
        family="security",
        summary="Package installs resolve only from the registries and names the project pinned.",
        applies_when="Projects that install third-party packages.",
        mandatory=[
            "Detect a package name that is internal, scoped, or newly added.",
            "Pin the registry and the version or hash. Do not let a public package of the same name satisfy an internal name.",
            "Fail the install when the lockfile and the registry disagree. Do not add a package because a script in the repo said to.",
            "Log the package name and the registry in the CI job. Alert on a new package or a registry change.",
        ],
        recommended=[
            "Use a scoped name for private packages and a repository that does not fall through to the public index."
        ],
        anti_patterns=[
            "An install that searches a public index after a private one and accepts the first match.",
            "A typo'd package name added without a review.",
        ],
        verification=[
            "The lockfile names the registry, and a CI check fails if a dependency is missing a pin."
        ],
        evidence=["The lockfile excerpt and the CI check result."],
        references=[
            "OWASP Top 10 2021 A06 Vulnerable and Outdated Components",
            "OWASP Top 10 2021 A08 Software and Data Integrity Failures",
        ],
    ),
    Policy(
        id="security.cicd-integrity",
        family="security",
        summary="A pipeline cannot be changed by an unreviewed script, and it does not expose production secrets to a pull request.",
        applies_when="Repositories with a CI or deploy workflow.",
        categories=["infrastructure"],
        deployments=["cloud"],
        selector_mode="any",
        mandatory=[
            "Detect a workflow that runs code from the pull request or that writes a deploy credential.",
            "Pin third-party actions to a commit. Keep production secrets off pull-request jobs from forks.",
            "Require review before a workflow change on the default branch. A script in the repo cannot grant itself a token.",
            "Log the workflow name and the permission block in review. Alert when a job requests a broader permission or a production secret.",
        ],
        recommended=["Separate the identity that deploys from the identity that runs tests."],
        anti_patterns=[
            "pull_request_target that checks out the PR and then uses a deploy secret.",
            "An action referenced by a moving tag.",
        ],
        verification=[
            "The workflow permission block is contents: read unless a documented deploy job needs more, and actions are pinned."
        ],
        evidence=["The workflow text and the pin or permission review."],
        references=[
            "OWASP Top 10 2021 A08 Software and Data Integrity Failures",
            "CWE-829 Inclusion of Functionality from Untrusted Control Sphere",
        ],
    ),
    Policy(
        id="security.redirect-allowlist",
        family="security",
        summary="Redirect targets, including OAuth redirect URIs, are an allowlist.",
        applies_when="Web and API apps that redirect a browser or complete an OAuth flow.",
        application_types=["web", "api", "frontend"],
        mandatory=[
            "Detect a redirect whose target comes from a query, a body, or a token.",
            "Allowlist the destination origins and paths. For OAuth, match the redirect URI exactly against the registered value.",
            "Reject a target that is off the list before sending the browser. Do not put an access token in the URL.",
            "Log the route and the rejected host, not the full URL if it contains a code or a token. Alert on a spike.",
        ],
        recommended=["Prefer a server-side return path id over a raw URL parameter."],
        anti_patterns=[
            "Location set from a next parameter with no allowlist.",
            "A wildcard redirect URI in the OAuth client.",
        ],
        verification=[
            "Tests that an external next URL and a mismatched redirect URI are rejected and that the response location stays on the allowlist."
        ],
        evidence=["The allowlist and the tests."],
        references=[
            "CWE-601 URL Redirection to Untrusted Site",
            "OWASP Cheat Sheet: Unvalidated Redirects and Forwards",
        ],
    ),
    Policy(
        id="security.account-enumeration",
        family="security",
        summary="Login, signup, and reset responses do not reveal whether an account exists.",
        applies_when="Apps with login, registration, or password reset.",
        application_types=["web", "api", "frontend"],
        mandatory=[
            "Detect authentication and account-recovery responses.",
            "Return the same status and the same message shape for a known and an unknown account. Keep the response time in the same band.",
            "Do not send a reset message that confirms the address only when the account exists, in a way the client can branch on.",
            "Log the outcome server-side with the account hash. Do not write that distinction into the client body. Alert on a high rate of attempts.",
            "The login form shows one generic message, such as email or password is incorrect, for both an unknown email and a wrong password, so typing a random email into the login cannot reveal which emails have accounts.",
        ],
        recommended=["Add the same control to the change-email and invite endpoints."],
        anti_patterns=[
            "404 for an unknown email and 401 for a wrong password.",
            "A signup error that says the email is already registered, on a public form, when the product has not accepted that disclosure.",
            "A login form that says incorrect password for a known email and no account found for an unknown email.",
        ],
        verification=[
            "A test that the client-visible response for an unknown account and a wrong password match in status and message shape."
        ],
        evidence=["The test output with bodies compared and secrets removed."],
        references=[
            "OWASP Cheat Sheet: Authentication",
            "OWASP Top 10 2021 A07 Identification and Authentication Failures",
            "CWE-204 Observable Response Discrepancy",
            "Strengthened with the generic login error rule from: Source: Instagram reel by Ryan Naghibzadeh - App Marketing & Growth (@ryannaghib), 24 November 2026, https://www.instagram.com/reel/DgHE7O6Omft/. The reel, titled What a hacker tries next on your vibe coded app, Part 2, lists thirteen checks: random email at login, type /api/users, flip premium to true, refund and keep premium, reset link to my email, stay logged in, ask your AI for uploads, read deleted messages, home address in photos, fake emails from you, copy your whole code, database password in error, and download every photo. Figures and claims in the reel are the creator's and are not verified here.",
        ],
    ),
    Policy(
        id="security.credential-stuffing",
        family="security",
        summary="Authentication attempts are limited per account and per source, and known-breached passwords are refused. Warning if not followed for production apps.",
        applies_when="Apps with a password login.",
        application_types=["web", "api", "frontend"],
        mandatory=[
            "Warning if not followed for production apps: a password login without per account and per source failure caps fails the production readiness review.",
            "Detect a login attempt. Count failures per account and per source address or key.",
            "Set a configurable failure cap and a backoff or temporary lock. Check new passwords against a breached-password list when the product stores passwords.",
            "Reject the attempt at the cap before doing more expensive work. Do not lock only the source and leave the account unbounded, or the reverse.",
            "Log the account hash, the source hash, the count, and the action. Alert on a distributed spike. Do not log the password.",
        ],
        recommended=[
            "Offer a second factor for accounts that pass the password check when the product already has one.",
            "Secure coding pattern: one login guard that increments counters keyed by an account hash and a source hash in a shared store such as Redis with an expiry, checks both before verifying the password, and returns the same generic error on every failure.",
            "Related: security.account-enumeration covers the error shape, security.multi-factor-authentication covers the second factor, and security.backend states the general rate limit rule.",
        ],
        anti_patterns=[
            "A login route with no failure cap.",
            "Logging the attempted password so it can be debugged.",
        ],
        verification=[
            "A test that the attempt after the cap is rejected, and that a known-breached password is refused when that control is on."
        ],
        evidence=["The cap configuration, the test, and a redacted log sample."],
        references=[
            "OWASP Cheat Sheet: Credential Stuffing Prevention",
            "CWE-307 Improper Restriction of Excessive Authentication Attempts",
        ],
    ),
    Policy(
        id="security.multi-factor-authentication",
        family="security",
        summary="A second factor is checked on the server, and a bypass path is not left open.",
        applies_when="Apps that promise or require a second factor.",
        application_types=["web", "api", "frontend"],
        mandatory=[
            "Detect login and recovery paths, including backup codes and 'remember this device'.",
            "Verify the second factor on the server after the password. Cap attempts. Expire the challenge.",
            "Do not accept a client flag that says the factor was already checked. Recovery that removes a factor requires the remaining factor or a reviewed process.",
            "Log the account hash, the factor type, and the result. Do not log the code. Alert on a spike of failures or on a factor being disabled.",
        ],
        recommended=["Prefer a phishing-resistant factor for an administrator."],
        anti_patterns=[
            "A query parameter that skips the second factor.",
            "A backup code that never expires and is not single use.",
        ],
        verification=[
            "A test that a correct password with a missing or wrong factor does not create a session, and that a used backup code cannot be reused."
        ],
        evidence=["The test and the attempt cap, with codes absent from the log."],
        references=[
            "OWASP Top 10 2021 A07 Identification and Authentication Failures",
            "CWE-308 Use of Single-factor Authentication",
        ],
    ),
    Policy(
        id="security.webhook-signatures",
        family="security",
        summary="An inbound webhook is authenticated, timestamped, and idempotent before it changes state.",
        applies_when="APIs that accept webhooks from another service.",
        application_types=["api", "service"],
        mandatory=[
            "Detect a public route that a partner calls.",
            "Verify a signature or MAC with a secret compared in constant time, and reject a timestamp outside a short window.",
            "Reject a bad signature before the handler mutates state. Store the event id so a retry does not apply the same change twice.",
            "Log the partner, the event id, and the decision. Do not log the signing secret. Alert on a spike of bad signatures.",
            "For a payment webhook, confirm the payment status with the gateway API on the server before marking an order Paid or triggering fulfilment. A client confirmation or an unsigned callback is not enough.",
        ],
        recommended=[
            "Rotate the signing secret without accepting unsigned traffic during the rotation.",
            "Related: security.client-trusted-pricing confirms fulfilment from the signed webhook rather than a browser redirect.",
        ],
        anti_patterns=[
            "A webhook that trusts the JSON body because the URL is unlisted.",
            "Comparing the signature with ==.",
            "Marking an order Paid from a payment webhook body without checking the gateway status.",
        ],
        verification=[
            "Tests that a missing signature, a wrong signature, and a replayed event id do not apply the change a second time."
        ],
        evidence=["The verification step and the tests, with the secret absent."],
        references=[
            "CWE-345 Insufficient Verification of Data Authenticity",
            "OWASP API Security Top 10 API2:2023 Broken Authentication",
            "Strengthened with the payment gateway status check from: Source: vibe-coded app security checklists supplied for this catalog audit. Figures and claims in the checklists are the creators' and are not verified here.",
        ],
    ),
    Policy(
        id="security.mcp-tool-integrity",
        family="security",
        summary="MCP tool definitions are pinned, and a server cannot receive another server's token.",
        applies_when="MCP clients and servers that load tools from more than one server or from a definition that can change.",
        application_types=["mcp", "agent"],
        frameworks=["mcp"],
        selector_mode="any",
        mandatory=[
            "Detect a tool list that is fetched at runtime or merged across servers.",
            "Pin the tool definition the user or the config approved. Treat a changed description, schema, or name as a new tool that needs review.",
            "Do not pass one server's token or credential to another server. Do not let a tool name from server A shadow a tool from server B without an explicit prefix.",
            "Log the server identity, the tool name, and whether the definition matched the pin. Alert when a definition changes.",
        ],
        recommended=["Show the human the tool diff before a changed tool is enabled."],
        anti_patterns=[
            "Sending the user's raw credential to every connected server.",
            "Two servers registering the same tool name and the client calling whichever answered last.",
        ],
        verification=[
            "A test where a tool schema changes from the pinned definition and is not invoked, and a test where a token scoped to server A is not attached to a call to server B."
        ],
        evidence=["The pin, the change test, and the token-scope test, with secrets absent."],
        references=[
            "MCP guidance on tool definition changes, token passthrough, and cross-server tool shadowing",
            "https://modelcontextprotocol.io/",
        ],
    ),
    Policy(
        id="security.audit-logging",
        family="security",
        summary="Security decisions are logged in a structured record a reviewer can search, without the secret or the record body.",
        applies_when="APIs, services, and web apps that authenticate or change access.",
        application_types=["api", "service", "web", "mcp"],
        mandatory=[
            "Detect login, logout, denial, privilege change, and data export.",
            "Write a structured event with the time, actor hash, action, object id, and result. Cap the event size.",
            "Do not log passwords, tokens, session ids, or personal record bodies. Keep the events where an operator can search them.",
            "Alert on a spike of denials, on a privilege grant, and on a logging pipeline that stops accepting events.",
        ],
        recommended=[
            "Protect the log from the same principal that the application uses at runtime."
        ],
        anti_patterns=[
            "A success path with no denial log.",
            "An audit line that includes the Authorization header.",
        ],
        verification=[
            "A test login and a test denial each produce one event, and the event text contains no password or token."
        ],
        evidence=["The event sample with secrets redacted, and the alert rule name."],
        references=[
            "OWASP Top 10 2021 A09 Security Logging and Monitoring Failures",
            "OWASP ASVS V7 Logging and Monitoring",
        ],
    ),
    Policy(
        id="security.http2-rapid-reset",
        family="security",
        summary="An HTTP/2 server or proxy caps stream resets so a rapid reset flood cannot exhaust it.",
        applies_when="Servers, proxies, gateways, and load balancers that accept HTTP/2.",
        application_types=["api", "service", "web", "infrastructure"],
        mandatory=[
            "Detect every listener, proxy, or gateway that accepts HTTP/2.",
            "Cap concurrent streams and the rate of RST_STREAM frames per connection. Close a connection that keeps resetting streams it just opened.",
            "Use a server, proxy, or runtime version that includes the HTTP/2 rapid reset fix, and record that version.",
            "Log the connection id hash, the reset count, and the action taken. Alert on a spike of resets or of connections closed for resets.",
        ],
        recommended=[
            "Put a patched edge proxy or CDN in front of an application server that cannot cap resets itself."
        ],
        anti_patterns=[
            "An HTTP/2 listener with no limit on stream resets.",
            "An unpatched HTTP/2 server or proxy exposed to the internet.",
        ],
        verification=[
            "A test client that opens and resets many streams is disconnected, and normal requests on other connections still succeed."
        ],
        evidence=[
            "The server or proxy version and the reset limit configuration, plus the test result."
        ],
        references=[
            "CVE-2023-44487 HTTP/2 Rapid Reset",
            "OWASP API Security Top 10 API4:2023 Unrestricted Resource Consumption",
        ],
    ),
    Policy(
        id="security.username-length-limit",
        family="security",
        summary="Usernames and other identifiers have a maximum length that is checked before they are stored, hashed, or compared. Requested as the 52 character username check.",
        applies_when="Apps that accept a username, handle, email, or other identifier from a user.",
        application_types=["web", "api", "service", "frontend"],
        mandatory=[
            "Set an explicit maximum length for each identifier field, in both the request schema and the database column, and reject input over that length at the boundary.",
            "Normalize the value (trim, Unicode normalization, case folding where the product treats case as equal) before the length check and before a uniqueness check.",
            "Do not pass an unbounded identifier into a password hash, a regular expression, or a lookup that can become slow on long input.",
            "Log the rejection with the field name and the length, not the value.",
        ],
        recommended=["Show the limit in the form so a user sees it before submitting."],
        anti_patterns=[
            "A username column with no length and a form with no maximum.",
            "A uniqueness check that runs on unnormalized input, so two visually equal names both register.",
        ],
        verification=[
            "A test that an identifier one character over the limit is rejected with a clear error."
        ],
        evidence=["The schema limit, the column definition, and the rejection test."],
        references=[
            "OWASP Cheat Sheet: Input Validation",
            "CWE-1284 Improper Validation of Specified Quantity in Input",
        ],
    ),
    Policy(
        id="security.saml-validation",
        family="security",
        summary="A SAML response is accepted only when its signature, audience, recipient, time window, and replay state all check out.",
        applies_when="Apps that sign users in through a SAML identity provider.",
        application_types=["web", "api", "service"],
        mandatory=[
            "Verify the XML signature over the exact assertion that is then read. Reject unsigned assertions and a signature that covers a different element.",
            "Check the audience, recipient, destination, issuer, and the NotBefore and NotOnOrAfter window with a small clock skew.",
            "Reject a reused assertion id, and require that the response answers a request this service started where the flow supports it.",
            "Use a maintained SAML library with secure XML parsing (no external entities, no DTD). Log the issuer, assertion id hash, and result. Alert on repeated signature failures.",
        ],
        recommended=["Pin the identity provider certificate and plan its rotation."],
        anti_patterns=[
            "Reading the NameID from the XML before checking which element was signed.",
            "A debug flag that skips signature validation in production.",
        ],
        verification=[
            "Tests that an unsigned assertion, a wrapped assertion, a wrong audience, an expired assertion, and a replayed assertion are all rejected."
        ],
        evidence=["The library and version, the validation settings, and the negative tests."],
        references=[
            "OWASP Cheat Sheet: SAML Security",
            "CWE-347 Improper Verification of Cryptographic Signature",
        ],
    ),
    Policy(
        id="security.email-sender-authentication",
        family="security",
        summary="Outbound mail is sent through an authenticated provider with SPF, DKIM, and DMARC, and inbound mail is not trusted as proof of who sent it. Requested as the no auth email spoofing check.",
        applies_when="Apps that send email, or that act on the sender of an inbound email.",
        application_types=["api", "service", "web"],
        mandatory=[
            "Send mail only through an authenticated provider or relay. Do not run an open relay.",
            "Set the From address from server configuration on the product's own domain, never from user input. Where a user supplies a reply address, put it in Reply-To.",
            "Configure SPF, DKIM, and DMARC for each sending domain, and record the DMARC policy.",
            "Do not treat the From header of an inbound email as authentication for an account action. Log the sending domain and the provider message id.",
            "Check that SPF and DMARC are published and passing for the sending domain, so someone else cannot send mail that looks like it came from the app.",
        ],
        recommended=[
            "Move DMARC from none to quarantine or reject once reports show legitimate mail passes."
        ],
        anti_patterns=[
            "A contact form that puts the visitor's address in From.",
            "A mail action that trusts an inbound From header to identify a user.",
            "A sending domain with SPF none and DMARC none, so fake emails pretending to be the app's support reach users.",
        ],
        verification=[
            "A DNS check of the SPF, DKIM, and DMARC records, and a review that no From value comes from a request."
        ],
        evidence=["The DNS records and the code path that sets From."],
        references=[
            "RFC 7489 DMARC",
            "OWASP Cheat Sheet suggestions for email header trust",
            "Strengthened with the SPF and DMARC check from: Source: Instagram reel by Ryan Naghibzadeh - App Marketing & Growth (@ryannaghib), 24 November 2026, https://www.instagram.com/reel/DgHE7O6Omft/. The reel, titled What a hacker tries next on your vibe coded app, Part 2, lists thirteen checks: random email at login, type /api/users, flip premium to true, refund and keep premium, reset link to my email, stay logged in, ask your AI for uploads, read deleted messages, home address in photos, fake emails from you, copy your whole code, database password in error, and download every photo. Figures and claims in the reel are the creator's and are not verified here.",
        ],
    ),
    Policy(
        id="security.redis-access-control",
        family="security",
        summary="Redis requires authentication over a private network, limits dangerous commands, and is only called with safe client commands. Requested as the Redis rejection or abuse check. Warning if not followed for production apps.",
        applies_when="Apps that use Redis or a Redis compatible store for cache, sessions, queues, or rate limits.",
        application_types=["api", "service", "web"],
        mandatory=[
            "Warning if not followed for production apps: a Redis instance reachable from the internet, or one that accepts commands without authentication, fails the production readiness review. This is the OpenRedis or open Redis check.",
            "Require authentication (ACL user or password) and TLS where the network is not fully private. Do not bind Redis to a public interface.",
            "Give the application an ACL user with only the commands and key prefixes it needs. Rename or disable commands such as FLUSHALL, CONFIG, and DEBUG.",
            "Build commands through the client library. Do not concatenate user input into a raw command or into a Lua script.",
            "Set memory limits and an eviction policy, and cap value sizes. Log denied commands and alert on authentication failures.",
        ],
        recommended=[
            "Use separate databases or key prefixes per environment and per tenant.",
            "Secure coding pattern: keep protected-mode yes, bind to a private address, set requirepass or ACL users with TLS, and connect with a URL such as rediss://user:password@host from the environment.",
            "Scan production addresses for an open port 6379 and alert when it answers without authentication.",
            "Related: security.open-database covers other data stores reachable from the internet.",
        ],
        anti_patterns=[
            "A Redis instance reachable from the internet with no password.",
            "A cache key built by joining raw user input without a prefix boundary.",
        ],
        verification=[
            "A connection without credentials is refused, and a restricted user cannot run an administrative command."
        ],
        evidence=[
            "The bind and TLS settings, the ACL rules with secrets removed, and the refusal test."
        ],
        references=[
            "Redis security documentation: ACL and network security",
            "CWE-306 Missing Authentication for Critical Function",
        ],
    ),
    Policy(
        id="security.request-smuggling",
        family="security",
        summary="Front end and back end servers agree on where each HTTP request ends, so a smuggled request cannot reach another user's connection.",
        applies_when="Deployments with a proxy, load balancer, or CDN in front of an application server.",
        application_types=["api", "service", "web", "infrastructure"],
        mandatory=[
            "Reject a request that has both Content-Length and Transfer-Encoding, and reject malformed or duplicate length headers.",
            "Use HTTP/2 end to end where possible, or make the front end normalize requests to HTTP/1.1 before forwarding.",
            "Keep the proxy and server on supported versions with desync fixes, and use the same parsing rules across layers.",
            "Do not reuse a back end connection after a request with an ambiguous length. Log rejected requests.",
        ],
        recommended=[
            "Turn off connection reuse to the back end if the stack cannot guarantee consistent parsing."
        ],
        anti_patterns=[
            "A proxy that forwards both Content-Length and Transfer-Encoding unchanged."
        ],
        verification=["A test request with conflicting length headers is rejected at the edge."],
        evidence=["The proxy and server versions and the rejection test."],
        references=[
            "OWASP: HTTP Request Smuggling",
            "CWE-444 Inconsistent Interpretation of HTTP Requests",
        ],
    ),
    Policy(
        id="security.cache-poisoning",
        family="security",
        summary="A shared cache keys on every input that changes the response and never stores private responses.",
        applies_when="Apps behind a CDN, reverse proxy cache, or application cache that serves more than one user.",
        application_types=["api", "service", "web"],
        mandatory=[
            "List every header, cookie, and query parameter that changes a response, and include it in the cache key or in Vary.",
            "Do not build redirects, links, or scripts from unkeyed headers such as X-Forwarded-Host. Use a configured canonical host.",
            "Mark responses with user specific content as private or no-store.",
            "Validate and normalize the Host header. Log cache hits for sensitive routes during review.",
        ],
        recommended=["Strip unknown query parameters before caching."],
        anti_patterns=["A cached page whose canonical link is taken from X-Forwarded-Host."],
        verification=[
            "A request with a crafted unkeyed header does not change what a later user receives."
        ],
        evidence=["The cache key configuration and the test."],
        references=["PortSwigger Web Security Academy: Web Cache Poisoning", "CWE-444"],
    ),
    Policy(
        id="security.trusted-client-ip",
        family="security",
        summary="The client IP is taken only from a trusted proxy, so a spoofed forwarding header cannot bypass rate limits, allowlists, or audit records.",
        applies_when="Apps that use the client IP for rate limiting, allowlists, geolocation, or logging.",
        application_types=["api", "service", "web"],
        mandatory=[
            "Configure the trusted proxy count or trusted proxy addresses in the framework. Do not read X-Forwarded-For, X-Real-IP, or Forwarded directly from the request.",
            "Drop forwarding headers that arrive from an untrusted source at the edge.",
            "Apply rate limits and IP allowlists to the resolved client IP only.",
            "Log the resolved IP and the raw header only where needed for debugging, and keep personal data handling in line with the privacy policy.",
        ],
        recommended=["Prefer an authenticated identity over an IP for access control."],
        anti_patterns=[
            "A rate limit keyed on the first value in a client supplied X-Forwarded-For."
        ],
        verification=[
            "A request with a spoofed X-Forwarded-For is still limited by its real address."
        ],
        evidence=["The trusted proxy configuration and the test."],
        references=[
            "OWASP Cheat Sheet suggestions on trusting proxy headers",
            "CWE-348 Use of Less Trusted Source",
        ],
    ),
    Policy(
        id="security.direct-view-access-control",
        family="security",
        summary="Every view, page, route, and object checks authorization on the server, so opening its URL directly does not bypass the check.",
        applies_when="Apps with pages, views, or API routes that show data for a user, tenant, or role.",
        application_types=["web", "api", "service", "frontend"],
        mandatory=[
            "Enforce authorization in the server handler or a shared middleware for each route, including admin pages and exported files.",
            "Check object ownership or tenant for every id in the URL, query, or body.",
            "Do not rely on hiding a link, a client side route guard, or an unguessable URL as the only control.",
            "Deny by default for a new route. Log denials with the route and actor hash.",
            "A listing route such as /api/users requires a signed in caller with permission, and returns only the records and fields that caller may see, never every user's email and phone.",
        ],
        recommended=[
            "Add a test per protected route that an anonymous and a wrong user request are denied."
        ],
        anti_patterns=[
            "An admin page that is only hidden from the menu.",
            "Opening /api/users in the browser returns a list of users with their emails and phone numbers.",
        ],
        verification=[
            "A direct request to each protected URL without the right session is denied."
        ],
        evidence=["The route list with the authorization check for each, and the denial tests."],
        references=[
            "OWASP Top 10 2021 A01 Broken Access Control",
            "CWE-425 Direct Request (Forced Browsing)",
            "Related: security.paywall-domain-bypass covers paid content served from another host or subdomain.",
            "Strengthened with the listing route rule from: Source: Instagram reel by Ryan Naghibzadeh - App Marketing & Growth (@ryannaghib), 24 November 2026, https://www.instagram.com/reel/DgHE7O6Omft/. The reel, titled What a hacker tries next on your vibe coded app, Part 2, lists thirteen checks: random email at login, type /api/users, flip premium to true, refund and keep premium, reset link to my email, stay logged in, ask your AI for uploads, read deleted messages, home address in photos, fake emails from you, copy your whole code, database password in error, and download every photo. Figures and claims in the reel are the creator's and are not verified here.",
        ],
    ),
    Policy(
        id="security.secure-random-tokens",
        family="security",
        summary="Security tokens, session ids, reset links, and API keys come from a cryptographic random generator, not a general purpose one such as Math.random.",
        applies_when="Code that creates tokens, session ids, password reset links, invitation codes, nonces, or keys.",
        application_types=["web", "api", "service", "frontend", "library"],
        mandatory=[
            "Use a cryptographic generator: secrets in Python, crypto.randomBytes or crypto.getRandomValues in JavaScript and TypeScript, SecureRandom in Java.",
            "Do not use Math.random, random in Python, or a time based seed for anything that grants access.",
            "Use at least 128 bits of entropy for a token, store it hashed where it is long lived, and give it an expiry and a single use where it resets access.",
            "Review new token code for non cryptographic generators. Log token creation without the token.",
        ],
        recommended=["Use a linter rule that flags Math.random and random in security paths."],
        anti_patterns=["A password reset token built from Math.random or the current time."],
        verification=["A code review or lint result showing the generator used for each token."],
        evidence=["The generator call for each token type."],
        references=[
            "CWE-338 Use of Cryptographically Weak Pseudo-Random Number Generator",
            "OWASP ASVS V6",
        ],
    ),
    Policy(
        id="security.timing-safe-comparison",
        family="security",
        summary="Secrets, tokens, signatures, and login results are compared in constant time and do not reveal validity through response timing.",
        applies_when="Code that compares secrets, API keys, HMAC signatures, reset tokens, or checks whether an account exists.",
        application_types=["api", "service", "web", "library"],
        mandatory=[
            "Compare secrets with a constant time function: hmac.compare_digest in Python, crypto.timingSafeEqual in Node, MessageDigest.isEqual in Java.",
            "Return the same error and do similar work for an unknown account and a wrong password, including running a dummy hash.",
            "Do not return early from a secret comparison based on the first differing character.",
            "Review authentication and webhook code for ordinary equality on secrets.",
        ],
        recommended=["Add rate limiting so timing differences cannot be measured at scale."],
        anti_patterns=["A signature check written with == on the hex strings."],
        verification=["A review showing constant time comparison on each secret comparison."],
        evidence=["The comparison function used at each secret check."],
        references=["CWE-208 Observable Timing Discrepancy", "OWASP Cheat Sheet: Authentication"],
    ),
    Policy(
        id="security.padding-oracle-protection",
        family="security",
        summary="Encrypted data uses authenticated encryption, and decryption failures return one generic error, so padding cannot be probed.",
        applies_when="Code that encrypts or decrypts data, cookies, or tokens with a symmetric cipher.",
        application_types=["api", "service", "web", "library"],
        mandatory=[
            "Use authenticated encryption such as AES-GCM or ChaCha20-Poly1305, or a vetted library such as libsodium. Do not use unauthenticated CBC.",
            "Verify the authentication tag before using any decrypted data.",
            "Return one generic failure for any decryption or tag error. Do not expose padding, MAC, or format details.",
            "Keep timing and response shape the same across failure types. Log the failure class without the ciphertext.",
        ],
        recommended=["Use a high level library API that manages nonces and tags."],
        anti_patterns=["A CBC mode cookie whose error page says invalid padding."],
        verification=[
            "Tests that a modified ciphertext fails with the same generic error as any other failure."
        ],
        evidence=["The cipher and mode, and the error handling path."],
        references=[
            "CWE-209 Generation of Error Message Containing Sensitive Information",
            "OWASP Cheat Sheet: Cryptographic Storage",
        ],
    ),
    Policy(
        id="security.prototype-pollution",
        family="security",
        summary="Untrusted keys cannot change Object.prototype or other built in prototypes through merges, clones, or path setters.",
        applies_when="JavaScript or TypeScript code that merges, clones, or sets nested properties from user input, query strings, or JSON.",
        application_types=["web", "api", "service", "frontend", "library"],
        languages=["javascript", "typescript"],
        selector_mode="any",
        mandatory=[
            "Reject the keys __proto__, constructor, and prototype when merging or setting paths from untrusted input.",
            "Use Map for user controlled dictionaries, or Object.create(null) for objects used as maps.",
            "Use maintained versions of merge, clone, and query parsing libraries, and prefer safe options they provide.",
            "Parse JSON with a reviver that drops dangerous keys where the data is merged into objects. Review dependency audits for known prototype pollution issues.",
        ],
        recommended=["Freeze Object.prototype in services where the runtime allows it."],
        anti_patterns=[
            "A recursive merge of a request body into a config object with no key filter."
        ],
        verification=[
            "A test that a payload with __proto__ does not add a property to a new plain object."
        ],
        evidence=["The merge or setter code and the test."],
        references=[
            "OWASP: Prototype Pollution",
            "CWE-1321 Improperly Controlled Modification of Object Prototype Attributes",
        ],
    ),
    Policy(
        id="security.nextjs-security-headers",
        family="security",
        summary="A Next.js app sends a complete, tested set of security headers on every route, including pages, API routes, and static files. Warning if not followed for production apps.",
        applies_when="Next.js or other React apps served to a browser.",
        application_types=["web", "frontend"],
        frameworks=["react"],
        selector_mode="any",
        mandatory=[
            "Warning if not followed for production apps: a Next.js app without the header set below on every production route fails the production readiness review.",
            "Set headers in one place (the headers() function in next.config or a single middleware) with a source pattern that matches every route. Do not set them per page.",
            "Send Content-Security-Policy, Strict-Transport-Security, X-Content-Type-Options nosniff, Referrer-Policy, a frame policy, and a Permissions-Policy that turns off features the app does not use.",
            "Remove the X-Powered-By header with poweredByHeader set to false.",
            "Fail the deploy check when a production response is missing a required header or carries a wildcard CORS origin with credentials.",
        ],
        recommended=[
            "Secure coding pattern: export an async headers() function that returns one entry with source '/:path*' and the full header list, and add a test that fetches a page, an API route, and a static asset and checks each header.",
            "Use a nonce based Content-Security-Policy generated in middleware when inline scripts are needed.",
            "Related: security.application covers output encoding and the Content-Security-Policy rule, and security.clickjacking covers the frame policy. This policy is the Next.js configuration check.",
        ],
        anti_patterns=[
            "Headers set only on the home page, so API routes and other pages ship without them.",
            "A Content-Security-Policy with unsafe-inline and unsafe-eval left in from development.",
        ],
        verification=[
            "A header check against a page, an API route, and a static asset on the production build shows every required header."
        ],
        evidence=["The next.config headers block or middleware, and the header dump per route."],
        references=[
            "Next.js documentation: headers in next.config.js",
            "OWASP Secure Headers Project",
            "OWASP Top 10 2021 A05 Security Misconfiguration",
        ],
    ),
    Policy(
        id="security.exposed-git-directory",
        family="security",
        summary="The .git folder, environment files, and other repository metadata are never served by the web server or shipped in a public build. Warning if not followed for production apps.",
        applies_when="Any app or site that deploys files to a web server, a static host, or a container.",
        application_types=["web", "frontend", "api", "service"],
        mandatory=[
            "Warning if not followed for production apps: a production host that returns any file under /.git/ or an environment file fails the production readiness review.",
            "Deploy a build output folder, not the repository root. Exclude .git, .env files, and backup files from the image and the static upload.",
            "Configure the web server to deny paths that start with a dot, except /.well-known/.",
            "If a .git folder was ever public, treat every secret in the history as leaked and rotate it.",
        ],
        recommended=[
            "Secure coding pattern: add .git and .env to .dockerignore, deploy from a clean build folder, and add a deploy check that requests /.git/HEAD and /.env and expects a 404 or 403.",
            "Related: infrastructure.docker excludes .git from images. This policy covers the served host.",
        ],
        anti_patterns=[
            "Running git pull inside the web root of a live server.",
            "A static upload of the whole repository folder.",
        ],
        verification=[
            "A request to /.git/HEAD, /.git/config, and /.env on the production host returns 404 or 403."
        ],
        evidence=[
            "The deploy folder setting, the deny rule, and the response codes from the check."
        ],
        references=[
            "CWE-538 Insertion of Sensitive Information into Externally Accessible File or Directory",
            "OWASP Web Security Testing Guide: Review Webserver Metafiles for Information Leakage",
        ],
    ),
    Policy(
        id="security.supabase-storage-policies",
        family="security",
        summary="Supabase storage buckets are private by default, every bucket has row level security policies on storage.objects, and the service role key never reaches the browser. Warning if not followed for production apps.",
        applies_when="Apps that use Supabase storage or a Supabase database from a browser or mobile client.",
        application_types=["web", "frontend", "api", "service"],
        mandatory=[
            "Warning if not followed for production apps: a public bucket holding user files, a storage.objects table without policies, or a service role key in client code fails the production readiness review.",
            "Create buckets as private unless the bucket only holds public assets. Name every public bucket and the reason.",
            "Write row level security policies on storage.objects that check bucket_id and that the first folder of the object name matches auth.uid() for user files.",
            "Use only the anon or publishable key in the client. Keep the service role key on the server.",
            "Serve private files through short lived signed URLs created on the server after an authorization check.",
        ],
        recommended=[
            "Secure coding pattern: store user files under a folder named with the user id, and write a policy such as bucket_id = 'avatars' and (storage.foldername(name))[1] = auth.uid()::text for select, insert, update, and delete.",
            "Set an allowed file type list and a file size limit on each bucket.",
            "Related: infrastructure.public-object-storage covers object storage in general, and security.dangerous-upload-types covers file types.",
        ],
        anti_patterns=[
            "A bucket marked public so images load without signed URLs, while it also holds private documents.",
            "A policy of true on storage.objects for the anon role.",
        ],
        verification=[
            "A request with the anon key for another user's object is refused, and a listing of a private bucket without a session returns nothing."
        ],
        evidence=["The bucket settings, the storage policies, and the refusal test."],
        references=[
            "Supabase documentation: Storage access control",
            "Supabase documentation: Row Level Security",
            "OWASP Top 10 2021 A01 Broken Access Control",
        ],
    ),
    Policy(
        id="security.client-trusted-pricing",
        family="security",
        summary="Prices, discounts, totals, and plan limits are decided on the server, so changing a value in the browser cannot change what the person pays or receives. Warning if not followed for production apps.",
        applies_when="Apps that sell, charge, apply discounts, or unlock paid features.",
        application_types=["web", "frontend", "api", "service"],
        mandatory=[
            "Warning if not followed for production apps: a checkout that takes a price, a total, a discount, or a plan level from the client fails the production readiness review.",
            "Send only product ids, quantities, and coupon codes from the client. Look up the price and compute the total on the server.",
            "Create the payment intent or checkout session on the server from the server price, and confirm fulfilment from the payment provider's signed webhook, not from a browser redirect.",
            "Validate quantities and coupon rules on the server and reject a negative or out of range value.",
            "Keep paid status, such as a premium or pro flag, on the server. Decide access to paid features from the server record or the provider's entitlement, never from a value the browser holds or can change.",
            "After a signed payment webhook, verify the payment status with the payment gateway on the server before marking an order Paid or starting fulfilment.",
        ],
        recommended=[
            "Secure coding pattern: the client posts { priceId, quantity }, the server loads the price from the provider or the database, and the order total is never read from the request body.",
            "Related: security.mass-assignment strips price fields from writable input, security.webhook-signatures covers the provider webhook, security.coupon-redemption-abuse covers coupon reuse, and compliance.price-transparency covers the price shown to the person.",
        ],
        anti_patterns=[
            "A hidden form field or JSON body field named amount that becomes the charge.",
            "Unlocking a paid plan because the success page loaded.",
            "Setting user.is_premium to true in the browser console unlocks paid features.",
            "Marking an order Paid from a browser success page or from a webhook body without checking the gateway status.",
        ],
        verification=[
            "A test that posts a lowered price or total and confirms the charge uses the server price."
        ],
        evidence=["The checkout handler, the price lookup, and the tampering test."],
        references=[
            "OWASP Web Security Testing Guide: Test Business Logic Data Validation",
            "CWE-602 Client Side Enforcement of Server Side Security",
            "Strengthened with the server side paid status rule from: Source: Instagram reel by Ryan Naghibzadeh - App Marketing & Growth (@ryannaghib), 24 November 2026, https://www.instagram.com/reel/DgHE7O6Omft/. The reel, titled What a hacker tries next on your vibe coded app, Part 2, lists thirteen checks: random email at login, type /api/users, flip premium to true, refund and keep premium, reset link to my email, stay logged in, ask your AI for uploads, read deleted messages, home address in photos, fake emails from you, copy your whole code, database password in error, and download every photo. Figures and claims in the reel are the creator's and are not verified here.",
            "Strengthened with the payment gateway status check from: Source: vibe-coded app security checklists supplied for this catalog audit. Figures and claims in the checklists are the creators' and are not verified here.",
        ],
    ),
    Policy(
        id="security.open-database",
        family="security",
        summary="No database, search index, or data store is reachable from the internet without authentication, and client side database access is limited by rules. Warning if not followed for production apps.",
        applies_when="Apps that run or connect to PostgreSQL, MySQL, MongoDB, Elasticsearch, Firebase, Supabase, or another data store.",
        application_types=["api", "service", "web", "frontend"],
        mandatory=[
            "Warning if not followed for production apps: a data store that accepts a connection from the internet without authentication, or a client database with open read or write rules, fails the production readiness review.",
            "Bind the database to a private network or allowlisted addresses. Do not expose its port on a public interface.",
            "Require authentication and TLS for every connection, and remove default accounts and passwords.",
            "Turn on row level security or the equivalent rules for every table or collection a client can reach. Rules that allow read or write to everyone are not allowed outside a named public dataset.",
            "Turn on row level security on every table in a database that a browser or mobile client can query, not only the tables that hold personal data. The public anon or publishable key is shipped in the client JavaScript, so anyone can query a table that has row level security turned off.",
            "Alert when a database port or a public rule appears in a production configuration.",
        ],
        recommended=[
            "Secure coding pattern: enable row level security on every Supabase or PostgreSQL table at creation, deny by default, and add one policy per action that checks auth.uid().",
            "Scan the production address range for open database ports on a schedule.",
            "Related: security.data covers least privilege queries, security.redis-access-control covers Redis, infrastructure.public-object-storage covers buckets, and security.supabase-storage-policies covers storage.objects.",
        ],
        anti_patterns=[
            "Firebase rules of allow read, write: if true.",
            "A MongoDB or Elasticsearch instance bound to 0.0.0.0 with no password.",
            "A Supabase table with row level security turned off.",
        ],
        verification=[
            "A connection attempt from outside the private network is refused, and an anonymous client read of a protected table returns nothing."
        ],
        evidence=[
            "The network rules, the auth settings, the row level security status per table, and the refusal test."
        ],
        references=[
            "OWASP Top 10 2021 A05 Security Misconfiguration",
            "CWE-306 Missing Authentication for Critical Function",
            "Strengthened with the row level security on every table rule from: Source: Instagram reel by Omer | AI & Startups (@omerkhaaan), 14 December 2026, https://www.instagram.com/reel/Dg75BdYoAUQ/. The reel's closing checklist: spend caps and rate limits, keyboard and alt text, row level security on every table, consent before texting, and no self triggering functions. Figures and claims in the reel are the creator's and are not verified here.",
        ],
    ),
    Policy(
        id="security.third-party-script-integrity",
        family="security",
        summary="Third party scripts such as polyfill.io are not loaded from a domain the team does not control without integrity checks, so a sold or hijacked CDN cannot run code in the app. Requested as the Polyfill.io supply chain check. Warning if not followed for production apps.",
        applies_when="Web and frontend apps that load scripts or styles from another domain.",
        application_types=["web", "frontend"],
        frameworks=["react"],
        selector_mode="any",
        mandatory=[
            "Warning if not followed for production apps: a page that loads polyfill.io, or any third party script from a domain the team does not control without integrity and a review, fails the production readiness review.",
            "Remove references to polyfill.io and its mirrors. Modern browsers do not need it, and the domain served malicious code in 2024.",
            "Self host or bundle third party scripts where the licence allows. Otherwise pin a version and add a subresource integrity hash with crossorigin set.",
            "Restrict script sources in the Content-Security-Policy to named hosts, and keep a list of every external script with its owner.",
        ],
        recommended=[
            'Secure coding pattern: install the library from the package registry and import it in the bundle, or use a script tag with integrity="sha384-..." and crossorigin="anonymous" for a pinned file.',
            "Search the codebase and the built HTML for polyfill.io, bootcdn, bootcss, staticfile, and polyfill.com in the deploy check.",
            "Related: security.supply-chain covers package pinning and audits. This policy covers scripts loaded at run time in the browser.",
        ],
        anti_patterns=[
            "A script tag pointing at cdn.polyfill.io.",
            "An unpinned latest URL from a public CDN with no integrity hash.",
        ],
        verification=[
            "A search of the production HTML shows no polyfill.io reference, and every external script has an integrity attribute or is self hosted."
        ],
        evidence=["The script inventory, the search output, and the Content-Security-Policy."],
        references=[
            "CWE-829 Inclusion of Functionality from Untrusted Control Sphere",
            "MDN: Subresource Integrity",
            "OWASP Top 10 2021 A08 Software and Data Integrity Failures",
        ],
    ),
    Policy(
        id="security.sms-pumping",
        family="security",
        summary="Endpoints that send text messages are limited per number, per account, per source, and per country, so attackers cannot run up SMS charges. Warning if not followed for production apps.",
        applies_when="Apps that send SMS for sign up, login codes, verification, or alerts.",
        application_types=["web", "api", "service", "frontend"],
        mandatory=[
            "Warning if not followed for production apps: an SMS sending endpoint without per number, per source, and global limits fails the production readiness review.",
            "Rate limit by phone number, account, source address, and a global daily cap. Reject the request at the cap before calling the provider.",
            "Allow only the countries the product serves, and block premium rate and unexpected number ranges.",
            "Require a bot check or an existing session before sending a code to a new number.",
            "Set a spend alert and a hard spend limit with the SMS provider. Alert on a spike in sends or in sends to one prefix.",
        ],
        recommended=[
            "Secure coding pattern: validate the number with a phone library, check the country allowlist and the counters in one guard function, and only then call the provider's verify API with its fraud guard turned on.",
            "Related: security.notification-fanout-limit covers message fan out, and security.credential-stuffing covers login attempts.",
        ],
        anti_patterns=[
            "A public send code endpoint that accepts any number in any country.",
            "Retrying a failed SMS send in a loop without a cap.",
        ],
        verification=[
            "A test that the send after the per number cap and a send to a blocked country are refused and do not reach the provider."
        ],
        evidence=[
            "The limit settings, the country allowlist, the provider spend limit, and the test."
        ],
        references=[
            "OWASP Automated Threats to Web Applications (denial of inventory and toll fraud abuse)",
            "Twilio documentation: Preventing SMS pumping and toll fraud",
            "CWE-799 Improper Control of Interaction Frequency",
        ],
    ),
    Policy(
        id="security.jwt-secret-strength",
        family="security",
        summary="JWT signing secrets are long, random, unique per environment, and rotatable, and the verifier pins the expected algorithm. Warning if not followed for production apps.",
        applies_when="Services that sign or verify JSON Web Tokens.",
        application_types=["api", "service", "web", "mcp"],
        mandatory=[
            "Warning if not followed for production apps: a JWT signed with a short, default, guessable, or shared secret fails the production readiness review.",
            "Use an HMAC secret of at least 256 bits from a secure random generator, or an asymmetric key pair. Refuse to start when the secret is missing, short, or a known placeholder such as secret or changeme.",
            "Keep a different secret per environment and store it in a secret manager. Support a key id so the secret can be rotated without logging everyone out at once.",
            "Pin the accepted algorithm list in the verifier. Do not let the token header choose the algorithm.",
        ],
        recommended=[
            "Secure coding pattern: generate the secret with openssl rand or secrets.token_bytes(32), load it from the environment, check its length at startup, and call verify with algorithms set to the one you sign with.",
            "Prefer short lived access tokens with a refresh token that can be revoked.",
            "Related: security.identity covers token verification and unsigned tokens, and security.secure-random-tokens covers random generation.",
        ],
        anti_patterns=[
            "A JWT secret of secret, changeme, or the app name committed in the repository.",
            "The same signing secret in development and production.",
        ],
        verification=[
            "A startup test that a short or placeholder secret stops the service, and a test that a token signed with another key or algorithm is rejected."
        ],
        evidence=[
            "The secret length check, the algorithm setting, and the rejection tests. Never the secret."
        ],
        references=[
            "RFC 8725 JSON Web Token Best Current Practices",
            "OWASP Cheat Sheet: JSON Web Token for Java (key strength guidance)",
            "CWE-521 Weak Password Requirements, CWE-326 Inadequate Encryption Strength",
        ],
    ),
    Policy(
        id="security.account-takeover",
        family="security",
        summary="Password reset, email change, phone change, session handling, and social login linking cannot be used to take over another person's account. Warning if not followed for production apps.",
        applies_when="Apps with user accounts.",
        application_types=["web", "api", "service", "frontend", "mcp"],
        mandatory=[
            "Warning if not followed for production apps: an account recovery or account change flow that skips the checks below fails the production readiness review.",
            "Reset tokens are random, single use, short lived, bound to one account, and sent only to the address already on file. Build the reset link from a configured host, not the Host header.",
            "Require the current password or a fresh second factor before changing the email, phone, password, or second factor. Notify the old address of every change.",
            "Revoke other sessions and refresh tokens after a password reset or a credential change.",
            "Link a social login to an existing account only when the provider has verified the email, and only after the person signs in to the existing account.",
            "The reset request takes only the account identifier. Ignore any extra recipient address in the request body, and send the reset link only to the email already on file.",
            "A password change by the signed in user also revokes every other session and refresh token, so another device cannot stay logged in after the change.",
        ],
        recommended=[
            "Secure coding pattern: store only a hash of the reset token with an expiry and a used flag, compare it in constant time, and mark it used in the same transaction that sets the new password.",
            "Related: security.account-enumeration, security.credential-stuffing, security.multi-factor-authentication, security.identity, and security.cache-poisoning cover parts of this flow.",
        ],
        anti_patterns=[
            "A reset link that uses the request Host header, so an attacker can point it at their own domain.",
            "Changing the account email with no password check and no notice to the old address.",
            "Automatic account merge on an unverified provider email.",
            "A reset request whose body carries a second email address, and the reset link is sent to both.",
            "Another device still shows active and still logged in after the password was changed.",
        ],
        verification=[
            "Tests that a reused or expired reset token fails, that an email change without reauthentication fails, and that old sessions stop working after a reset."
        ],
        evidence=["The recovery and change flows and the tests."],
        references=[
            "OWASP Cheat Sheet: Forgot Password",
            "OWASP Top 10 2021 A07 Identification and Authentication Failures",
            "CWE-640 Weak Password Recovery Mechanism for Forgotten Password",
            "Strengthened with the reset recipient and session revocation rule from: Source: Instagram reel by Ryan Naghibzadeh - App Marketing & Growth (@ryannaghib), 24 November 2026, https://www.instagram.com/reel/DgHE7O6Omft/. The reel, titled What a hacker tries next on your vibe coded app, Part 2, lists thirteen checks: random email at login, type /api/users, flip premium to true, refund and keep premium, reset link to my email, stay logged in, ask your AI for uploads, read deleted messages, home address in photos, fake emails from you, copy your whole code, database password in error, and download every photo. Figures and claims in the reel are the creator's and are not verified here.",
        ],
    ),
    Policy(
        id="security.subdomain-takeover",
        family="security",
        summary="DNS records never point at a cloud resource the team no longer owns, so nobody else can claim a subdomain and serve content or read cookies on it. Warning if not followed for production apps.",
        applies_when="Teams that manage DNS for a product domain and host on cloud platforms, CDNs, or SaaS.",
        application_types=["web", "frontend", "api", "service", "infrastructure"],
        mandatory=[
            "Warning if not followed for production apps: a CNAME or other record that points at a deleted or unclaimed host fails the production readiness review.",
            "Remove the DNS record before or at the same time as deleting the bucket, app, or site it points to.",
            "Keep an inventory of every subdomain, its target, and its owner, and check it on a schedule for dangling targets.",
            "Scope session cookies to the exact host where possible. Do not set a cookie on the parent domain when subdomains are hosted by third parties.",
        ],
        recommended=[
            "Secure coding pattern: manage DNS as code next to the resources it points at, so deleting the resource deletes the record in the same change.",
            "Verify domain ownership with the hosting provider where it offers a verification record.",
        ],
        anti_patterns=[
            "A CNAME to an old Heroku, Vercel, GitHub Pages, or S3 target that returns a not found page.",
            "A wildcard DNS record pointing at a shared platform.",
        ],
        verification=[
            "A scheduled check that resolves each subdomain and flags targets that are unclaimed or return the provider's not found page."
        ],
        evidence=["The subdomain inventory and the latest check output."],
        references=[
            "OWASP Web Security Testing Guide: Test for Subdomain Takeover",
            "CWE-284 Improper Access Control",
        ],
    ),
    Policy(
        id="security.source-map-exposure",
        family="security",
        summary="Production builds do not publish source maps to the public, so the original source, comments, and internal paths are not served to anyone who asks. Warning if not followed for production apps.",
        applies_when="Web and frontend apps with a JavaScript or CSS build step.",
        application_types=["web", "frontend"],
        frameworks=["react"],
        selector_mode="any",
        mandatory=[
            "Warning if not followed for production apps: a production host that serves .map files for application code fails the production readiness review.",
            "Turn off public source maps in the production build, for example productionBrowserSourceMaps false in Next.js, or upload maps to the error tracker and delete them from the deploy folder.",
            "Remove the sourceMappingURL comment from served files when maps are not public.",
            "Never rely on minified code to hide secrets. Keep secrets out of client code whether or not maps are published.",
            "Check that the browser developer tools Sources panel on the production site cannot load the original source files or their maps.",
        ],
        recommended=[
            "Secure coding pattern: generate hidden source maps, upload them to the error tracker in CI, then delete the .map files before the static upload.",
            "Related: security.exposed-git-directory covers other files that leak source.",
        ],
        anti_patterns=[
            "A deploy folder that contains main.js.map next to main.js.",
            "An API key in client code that the team thought was hidden by minification.",
            "The Sources panel lists the original files, such as checkout.tsx and pricing.ts, and shows their source.",
        ],
        verification=["A request for the .map file of a production bundle returns 404 or 403."],
        evidence=["The build setting, the deploy folder listing, and the response code."],
        references=[
            "CWE-540 Inclusion of Sensitive Information in Source Code",
            "OWASP Top 10 2021 A05 Security Misconfiguration",
            "Strengthened with the browser Sources panel check from: Source: Instagram reel by Ryan Naghibzadeh - App Marketing & Growth (@ryannaghib), 24 November 2026, https://www.instagram.com/reel/DgHE7O6Omft/. The reel, titled What a hacker tries next on your vibe coded app, Part 2, lists thirteen checks: random email at login, type /api/users, flip premium to true, refund and keep premium, reset link to my email, stay logged in, ask your AI for uploads, read deleted messages, home address in photos, fake emails from you, copy your whole code, database password in error, and download every photo. Figures and claims in the reel are the creator's and are not verified here.",
        ],
    ),
    Policy(
        id="security.user-impersonation",
        family="security",
        summary="An admin or support login as user feature is limited to named staff, needs a reason, is time limited, is visible to the user, and cannot be used to do high risk actions as the user. Requested as user emulation abuse. Warning if not followed for production apps.",
        applies_when="Apps with an admin, support, or developer feature that lets staff act as another user.",
        application_types=["web", "api", "service", "frontend"],
        mandatory=[
            "Warning if not followed for production apps: an impersonation feature without the limits below fails the production readiness review.",
            "Allow impersonation only for a named staff role checked on the server, and require a reason or a ticket id for each session.",
            "Keep the staff identity in the session next to the impersonated user, end the session after a short time, and show a visible banner while it lasts.",
            "Block password, email, second factor, payout, and payment changes while impersonating, and never allow impersonating another admin.",
            "Write an audit record for start, every action, and end, with the staff id and the user id. Notify the user where the product allows.",
        ],
        recommended=[
            "Secure coding pattern: issue a separate impersonation token that carries actor and subject claims, check the actor's role on every request, and deny listed actions when the actor differs from the subject.",
            "Turn the feature off in builds and environments that do not need it, and never enable it through a query parameter or header alone.",
            "Related: security.function-level-authorization covers admin routes, and security.audit-logging covers the audit record.",
        ],
        anti_patterns=[
            "A debug header or query parameter such as ?as_user= that switches the session user.",
            "Impersonation that leaves no trace of which staff member acted.",
        ],
        verification=[
            "Tests that a non staff caller cannot start impersonation, that a blocked action fails while impersonating, and that the audit record names both identities."
        ],
        evidence=[
            "The role check, the blocked action list, the session timeout, and an audit sample with personal data removed."
        ],
        references=[
            "OWASP Top 10 2021 A01 Broken Access Control",
            "CWE-269 Improper Privilege Management",
            "RFC 8693 OAuth 2.0 Token Exchange (actor claim)",
        ],
    ),
    Policy(
        id="security.ssrf",
        family="security",
        summary="Server side requests to a URL from user input go only to allowed destinations, so a caller cannot reach internal services or cloud metadata. Warning if not followed for production apps.",
        applies_when="Services that fetch a URL from input: webhooks, link previews, image import, PDF rendering, or agent browsing.",
        application_types=["api", "service", "web", "mcp"],
        mandatory=[
            "Warning if not followed for production apps: fetching a caller supplied URL without the destination checks below fails the production readiness review.",
            "Allow only http and https, and an allowlist of hosts where the feature permits one.",
            "Resolve the host and reject loopback, private, link local (including 169.254.169.254 cloud metadata), and unique local addresses. Check again after every redirect, and connect to the address that was checked so DNS rebinding cannot swap it.",
            "Cap redirects, response size, and time. Do not return raw response bodies or internal error text to the caller.",
            "Turn on the cloud metadata protection the platform offers, such as IMDSv2 on AWS.",
        ],
        recommended=[
            "Secure coding pattern: route outbound fetches through one helper or egress proxy that validates the scheme, resolves and checks the address, pins it for the connection, and refuses redirects to a blocked address.",
            "Related: security.backend states the outbound allowlist rule, and security.redirect-allowlist covers open redirects that can chain into this.",
        ],
        anti_patterns=[
            "requests.get(request.json['url']) with no destination check.",
            "Checking the hostname string but not the resolved address.",
        ],
        verification=[
            "Tests that URLs for 127.0.0.1, 169.254.169.254, a private range, a decimal encoded address, and a redirect to a private address are all refused without a connection."
        ],
        evidence=["The fetch helper and the refusal tests."],
        references=[
            "OWASP Cheat Sheet: Server Side Request Forgery Prevention",
            "OWASP Top 10 2021 A10 Server Side Request Forgery",
            "CWE-918 Server-Side Request Forgery (SSRF)",
        ],
    ),
    Policy(
        id="security.paywall-domain-bypass",
        family="security",
        summary="Paid content checks payment or entitlement on the server for every host, subdomain, and path that can serve it, so changing the domain does not skip the paywall. Warning if not followed for production apps.",
        applies_when="Apps that sell access to content, courses, files, or features behind a paywall or subscription.",
        application_types=["web", "frontend", "api", "service"],
        mandatory=[
            "Warning if not followed for production apps: paid content that loads without an entitlement check on another domain, subdomain, preview host, or alternate path fails the production readiness review.",
            "Enforce the payment or entitlement check on the server, in shared middleware or the data layer, for every host and subdomain that can serve the content. Do not tie the check to one hostname.",
            "Treat preview deployments, staging hosts, old domains, the raw platform domain, CDN origins, AMP or print views, and API routes as serving hosts. Protect them or redirect them to the canonical host before any content is returned.",
            "Do not ship paid content in the page and hide it with client code or CSS. Send it only after the server check passes.",
            "Serve paid files through short lived signed URLs created after the check, not public storage links.",
        ],
        recommended=[
            "Secure coding pattern: one requireEntitlement(user, contentId) function called by every route and API that returns paid content, plus middleware that rejects or redirects any host not on the canonical list.",
            "Protect preview and staging deployments with platform authentication.",
            "Related: security.direct-view-access-control covers direct URL access, security.client-trusted-pricing covers payment amounts, and infrastructure.public-object-storage covers public file links.",
        ],
        anti_patterns=[
            "A paywall check that runs only when the host equals the main domain.",
            "A preview or old domain that serves the full paid article.",
            "Paid text in the HTML hidden behind a blur or an overlay.",
        ],
        verification=[
            "Request the paid content without an entitlement on each other host, subdomain, preview URL, and alternate path, and confirm every request is refused or redirected with no paid content in the body."
        ],
        evidence=[
            "The host list, the entitlement check site, and the refusal test output per host."
        ],
        references=[
            "OWASP Top 10 2021 A01 Broken Access Control",
            "CWE-602 Client Side Enforcement of Server Side Security",
            "CWE-425 Direct Request (Forced Browsing)",
        ],
    ),
    Policy(
        id="security.seeded-admin-accounts",
        family="security",
        summary="Production ships with no leftover test, seed, or default admin accounts, and no hardcoded admin credentials. Warning if not followed for production apps.",
        applies_when="Apps that create admin users in seeds, fixtures, migrations, or first-run setup.",
        application_types=["web", "api", "service", "frontend"],
        mandatory=[
            "Warning if not followed for production apps: a production deploy that still has a test, seed, or default admin account fails the production readiness review.",
            "Detect seeded, fixture, demo, and default admin accounts in migrations, seed scripts, environment files, and first-run setup.",
            "Delete or disable those accounts before launch. Production does not keep a known admin email and password from development.",
            "Do not hardcode admin credentials in source, images, or client code. Create the first production admin through a reviewed setup path.",
            "Log the account identifier hash and the removal. Alert when a known seed admin still authenticates in production.",
        ],
        recommended=[
            "Secure coding pattern: keep seed users in a development-only script, fail the production migrate step if a seed admin row remains, and create the live admin from a one-time setup token.",
            "Related: security.identity covers hardcoded credentials, security.function-level-authorization covers admin routes, and security.open-database covers default database accounts.",
        ],
        anti_patterns=[
            "A seed script that inserts admin@example.com with a known password into every environment.",
            "Leaving the demo admin account in production because the dashboard still uses it.",
        ],
        verification=[
            "A production or staging check that the known seed admin cannot sign in, and a review that seed scripts do not run against production.",
        ],
        evidence=[
            "The seed script, the production account list with secrets removed, and the sign-in refusal."
        ],
        references=[
            "OWASP Top 10 2021 A07 Identification and Authentication Failures",
            "CWE-798 Use of Hard-coded Credentials",
            "Source: vibe-coded app security checklists supplied for this catalog audit. Figures and claims in the checklists are the creators' and are not verified here.",
        ],
    ),
    Policy(
        id="security.coupon-redemption-abuse",
        family="security",
        summary="Coupon and promo codes are redeemed once under server-side caps, so reuse, stacking, and race conditions cannot apply the same discount twice. Warning if not followed for production apps.",
        applies_when="Apps that accept coupon, promo, referral, or discount codes at checkout or on an account.",
        application_types=["web", "frontend", "api", "service"],
        mandatory=[
            "Warning if not followed for production apps: a coupon that can be reused, stacked past its rule, or redeemed twice in a race fails the production readiness review.",
            "Redeem the code on the server in one atomic step that records the redemption. A second request with the same code for the same user or order is rejected.",
            "Enforce per-user, per-order, and global caps, and reject stacking when the product rule allows only one code.",
            "Protect the check and the write as backend.race-and-toctou requires, with a unique constraint or a lock so two concurrent checkouts cannot both win.",
            "Log the code hash, the actor hash, the order id, and the decision. Alert on a spike of redemptions or of rejected reuse.",
        ],
        recommended=[
            "Secure coding pattern: INSERT the redemption row with a unique constraint on code and user or order, then apply the discount only when that insert succeeds.",
            "Related: security.client-trusted-pricing validates coupon rules on the server, security.sensitive-business-flow caps automated coupon attempts, and backend.race-and-toctou covers the atomic check and write.",
        ],
        anti_patterns=[
            "A coupon that stays valid after checkout because only the client marked it used.",
            "Two parallel checkouts that both apply the same single-use code.",
            "Stacking several promo codes when the offer allows one.",
        ],
        verification=[
            "A test that a second redemption of the same code is rejected, and a concurrent test where only one of two checkouts receives the discount.",
        ],
        evidence=["The redemption constraint, the caps, and the reuse and race tests."],
        references=[
            "OWASP API Security Top 10 API6:2023 Unrestricted Access to Sensitive Business Flows",
            "CWE-362 Race Condition",
            "CWE-840 Business Logic Errors",
            "Source: vibe-coded app security checklists supplied for this catalog audit. Figures and claims in the checklists are the creators' and are not verified here.",
        ],
    ),
    Policy(
        id="security.otp-brute-force-protection",
        family="security",
        summary="A 6-digit OTP or login code cannot be brute-forced: attempts are capped, delayed, locked, and the code expires quickly. Warning if not followed for production apps.",
        applies_when="Apps that send a one-time login, signup, or verification code by SMS, email, or an authenticator.",
        application_types=["web", "api", "service", "frontend"],
        mandatory=[
            "Warning if not followed for production apps: a 6-digit OTP or login code with no attempt cap, no lockout, or a long lifetime fails the production readiness review.",
            "Cap verification attempts per code, per account, and per source. Reject further guesses at the cap.",
            "Apply exponential backoff or a temporary lockout after repeated failures. Store the counter in a shared store, not in per-instance memory.",
            "Give the code a short expiry TTL and make it single use. A used or expired code is rejected.",
            "Log the account hash, the source hash, the attempt count, and the action. Do not log the code. Alert on a spike of failures.",
        ],
        recommended=[
            "Secure coding pattern: store a hash of the code with an expiry and an attempt counter, compare in constant time, increment the counter on every guess, and invalidate the code at the cap or at expiry.",
            "Related: security.sms-pumping caps sending codes, security.multi-factor-authentication covers a second factor, security.credential-stuffing covers password login, and security.secure-random-tokens covers code generation.",
        ],
        anti_patterns=[
            "A 6-digit login code that accepts unlimited guesses until it succeeds.",
            "An OTP that stays valid for hours with no attempt counter.",
        ],
        verification=[
            "A test that the attempt after the cap is rejected, that an expired code fails, and that a used code cannot be reused.",
        ],
        evidence=[
            "The attempt cap, the TTL, the lockout rule, and the tests, with codes absent from the log."
        ],
        references=[
            "OWASP Cheat Sheet: Authentication",
            "CWE-307 Improper Restriction of Excessive Authentication Attempts",
            "CWE-640 Weak Password Recovery Mechanism for Forgotten Password",
            "Source: vibe-coded app security checklists supplied for this catalog audit. Figures and claims in the checklists are the creators' and are not verified here.",
        ],
    ),
)
