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
        ],
        recommended=[
            "Prefer a short-lived access token plus revocation or rotation over a long-lived shared bearer token.",
            "Separate administrative scopes from ordinary scopes.",
        ],
        anti_patterns=[
            "A hardcoded password, API key, or private key.",
            "Accepting an algorithm of 'none' or an unsigned JWT.",
            "Logging the Authorization header or the raw token.",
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
)
