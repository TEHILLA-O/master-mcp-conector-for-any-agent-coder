"""Deterministic skill router. Scores stored skills and policy groups, then returns a short list.

The router does not call a language model. It matches keywords, tags, domains,
file-path hints, stage, stack, and content tokens. A weak or empty task returns
no matches instead of a random slice of the library.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from engineering_guardian.models.contracts import (
    RoutedSkillLoad,
    RoutedSkillMatch,
    RouteSkillsRequest,
    RouteSkillsResult,
)
from engineering_guardian.skills.library_catalog import CATALOG, SkillEntry

_TOKEN = re.compile(r"[a-z0-9][a-z0-9+.#_-]*")
_STOPWORDS = frozenset(
    {
        "a",
        "an",
        "and",
        "the",
        "to",
        "of",
        "for",
        "in",
        "on",
        "with",
        "from",
        "this",
        "that",
        "into",
        "over",
        "after",
        "before",
        "when",
        "then",
        "than",
        "or",
        "as",
        "by",
        "is",
        "are",
        "be",
        "it",
        "its",
        "at",
        "we",
        "our",
        "you",
        "your",
        "add",
        "make",
        "use",
        "using",
        "please",
        "need",
        "needs",
        "should",
        "must",
        "can",
        "will",
        "just",
        "also",
        "new",
        "change",
        "update",
        "work",
        "task",
        "code",
        "file",
        "files",
        "app",
        "project",
    }
)
_MIN_SCORE = 7
_WEAK_KEYWORDS = frozenset(
    {
        "ui",
        "image",
        "visual",
        "copy",
        "polish",
        "hero",
        "brand",
        "trust",
        "offer",
        "micro",
        "glow",
        "mood",
        "interaction",
    }
)
_MAX_LIMIT = 3
_MIN_LIMIT = 1
_MAX_RELATED_POLICIES = 4
_GENERIC_PATH_HINTS = frozenset(
    {
        ".tsx",
        ".jsx",
        ".css",
        ".vue",
        ".png",
        ".jpg",
        ".webp",
        "components/",
        "pages/",
        "assets/",
        "images/",
    }
)

_FALLBACK = (
    "No stored skill or policy group matched this task strongly. "
    "Call guardian_start_task with the task description, or guardian_get_standards "
    "for the stack. Do not load the full skill or policy library."
)
_LIMITATIONS = (
    "The router returns at most three compact matches. It does not return skill text or the full catalog.",
    "Guardian does not run a skill or its scripts. A skill never overrides a policy.",
    "No bundled skill covers security or legal checks. Those stay in the security and compliance policy groups.",
)


@dataclass(frozen=True)
class RouteTarget:
    id: str
    name: str
    kind: str
    area: str
    summary: str
    when_to_use: str
    keywords: tuple[str, ...]
    tags: tuple[str, ...]
    domains: tuple[str, ...]
    path_hints: tuple[str, ...]
    stages: tuple[str, ...]
    stacks: tuple[str, ...]
    related_policies: tuple[str, ...]
    load_tool: str
    load_arguments: tuple[tuple[str, str], ...]
    load_instruction: str
    policy_hints: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class _Score:
    target: RouteTarget
    score: int
    reasons: tuple[str, ...]
    strong_signals: int
    related_policies: tuple[str, ...]


def clamp_limit(limit: int) -> int:
    """Keep the result list inside 1..3 so a caller cannot dump the library."""
    return max(_MIN_LIMIT, min(_MAX_LIMIT, limit))


def _bundled_target(entry: SkillEntry, extra: RouteTarget) -> RouteTarget:
    return RouteTarget(
        id=entry.name,
        name=entry.title,
        kind="bundled_skill",
        area=entry.area,
        summary=entry.invoke_when,
        when_to_use=entry.invoke_when,
        keywords=tuple(dict.fromkeys(entry.keywords + extra.keywords)),
        tags=extra.tags,
        domains=extra.domains,
        path_hints=extra.path_hints,
        stages=extra.stages,
        stacks=extra.stacks,
        related_policies=entry.related_policies,
        load_tool="guardian_suggest_skills",
        load_arguments=(
            ("skill_name", entry.name),
            ("detail", "summary"),
        ),
        load_instruction=(
            f"Call guardian_suggest_skills with skill_name={entry.name} and detail=summary. "
            "Ask for detail=full only when you are about to apply the skill. "
            "Do not run scripts that ship with the skill unless the task owner asks."
        ),
    )


_BUNDLED_EXTRAS: dict[str, RouteTarget] = {
    "heydamir-unslop": RouteTarget(
        id="heydamir-unslop",
        name="",
        kind="bundled_skill",
        area="ui",
        summary="",
        when_to_use="",
        keywords=("vibecoded", "ai-looking", "clean up", "spacing", "typography"),
        tags=("unslop", "redesign", "landing", "dashboard"),
        domains=("ui", "frontend", "visual"),
        path_hints=(".tsx", ".jsx", ".css", ".vue", "components/", "pages/", "landing"),
        stages=("implement", "review", "design"),
        stacks=("react", "tailwind", "css", "html", "frontend"),
        related_policies=(),
        load_tool="",
        load_arguments=(),
        load_instruction="",
    ),
    "emil-design-eng": RouteTarget(
        id="emil-design-eng",
        name="",
        kind="bundled_skill",
        area="ui",
        summary="",
        when_to_use="",
        keywords=("reduced motion", "microinteraction", "duration", "keyframes"),
        tags=("animation", "motion", "tooltip", "popover", "easing"),
        domains=("ui", "frontend", "interaction"),
        path_hints=(".tsx", ".jsx", ".css", "components/"),
        stages=("implement", "review", "design"),
        stacks=("react", "css", "frontend"),
        related_policies=(),
        load_tool="",
        load_arguments=(),
        load_instruction="",
    ),
    "creative-design": RouteTarget(
        id="creative-design",
        name="",
        kind="bundled_skill",
        area="ui",
        summary="",
        when_to_use="",
        keywords=("image prompt", "art direction", "hero image", "stock graphic"),
        tags=("hero", "illustration", "brand", "visual"),
        domains=("ui", "creative", "visual"),
        path_hints=("hero", "assets/", "images/", ".png", ".jpg", ".webp"),
        stages=("implement", "review", "design"),
        stacks=("frontend", "design"),
        related_policies=(),
        load_tool="",
        load_arguments=(),
        load_instruction="",
    ),
    "psychological-design": RouteTarget(
        id="psychological-design",
        name="",
        kind="bundled_skill",
        area="copy",
        summary="",
        when_to_use="",
        keywords=("product copy", "call to action", "social proof", "fake proof"),
        tags=("copy", "headline", "cta", "messaging"),
        domains=("copy", "content", "marketing"),
        path_hints=("copy", "content/", "marketing"),
        stages=("implement", "review", "design"),
        stacks=("frontend", "content"),
        related_policies=(),
        load_tool="",
        load_arguments=(),
        load_instruction="",
    ),
}


def _policy_group(
    *,
    id: str,
    name: str,
    area: str,
    summary: str,
    when_to_use: str,
    keywords: tuple[str, ...],
    tags: tuple[str, ...],
    domains: tuple[str, ...],
    path_hints: tuple[str, ...],
    stages: tuple[str, ...],
    stacks: tuple[str, ...],
    related_policies: tuple[str, ...],
    task_category: str,
    review_tool: str,
    policy_hints: tuple[tuple[str, str], ...] = (),
) -> RouteTarget:
    return RouteTarget(
        id=id,
        name=name,
        kind="policy_group",
        area=area,
        summary=summary,
        when_to_use=when_to_use,
        keywords=keywords,
        tags=tags,
        domains=domains,
        path_hints=path_hints,
        stages=stages,
        stacks=stacks,
        related_policies=related_policies,
        load_tool="guardian_get_standards",
        load_arguments=(("task_category", task_category), ("detail", "summary")),
        load_instruction=(
            f"Call guardian_get_standards with task_category={task_category} and detail=summary. "
            f"Then call {review_tool} with the actual diff or evidence. "
            "Do not request the whole policy catalog."
        ),
        policy_hints=policy_hints,
    )


POLICY_GROUPS: tuple[RouteTarget, ...] = (
    _policy_group(
        id="policy.security",
        name="Security policies",
        area="security",
        summary="Security controls for auth, injection, secrets, MCP, and production app checks.",
        when_to_use="The task touches authentication, authorization, injection, secrets, SSRF, or another security control.",
        keywords=(
            "security",
            "injection",
            "xss",
            "csrf",
            "ssrf",
            "secret",
            "authentication",
            "authorization",
            "owasp",
            "vulnerab",
            "clickjack",
            "path traversal",
            "prompt injection",
            "account takeover",
            "jwt",
            "idor",
            "sql",
            "login",
            "auth",
            "token",
            "csp",
            "prototype pollution",
            "math.random",
            "source map",
            "sourcemap",
            "open redirect",
            "webhook signature",
            "webhook signatures",
            "seeded admin",
            "test admin",
            "coupon reuse",
            "promo code",
            "otp brute",
            "login code",
            "exposed api key",
            "graphql",
            "query depth",
            "race condition",
            "toctou",
            "secrets",
            "ci pipeline",
            "cicd",
        ),
        tags=("security", "auth", "injection", "secrets"),
        domains=("security",),
        path_hints=("auth", "security", "middleware", "login"),
        stages=("plan", "implement", "review", "verify"),
        stacks=("mcp",),
        related_policies=("security.application", "security.backend", "security.identity"),
        task_category="security",
        review_tool="guardian_review_security",
        policy_hints=(
            ("ssrf", "security.ssrf"),
            ("clickjack", "security.clickjacking"),
            ("path traversal", "security.path-traversal"),
            ("prompt injection", "security.prompt-injection"),
            ("account takeover", "security.account-takeover"),
            ("mcp", "security.mcp"),
            ("prototype pollution", "security.prototype-pollution"),
            ("math.random", "security.secure-random-tokens"),
            ("source map", "security.source-map-exposure"),
            ("sourcemap", "security.source-map-exposure"),
            ("open redirect", "security.redirect-allowlist"),
            ("webhook signature", "security.webhook-signatures"),
            ("webhook signatures", "security.webhook-signatures"),
            ("seeded admin", "security.seeded-admin-accounts"),
            ("test admin", "security.seeded-admin-accounts"),
            ("coupon reuse", "security.coupon-redemption-abuse"),
            ("promo code", "security.coupon-redemption-abuse"),
            ("otp brute", "security.otp-brute-force-protection"),
            ("login code", "security.otp-brute-force-protection"),
            ("exposed api key", "security.identity"),
            ("graphql", "security.graphql-query-limits"),
            ("query depth", "security.graphql-query-limits"),
            ("race condition", "backend.race-and-toctou"),
            ("csrf", "security.csrf"),
            ("ci pipeline", "security.cicd-integrity"),
            ("cicd", "security.cicd-integrity"),
        ),
    ),
    _policy_group(
        id="policy.architecture",
        name="Architecture policies",
        area="engineering",
        summary="Keep module boundaries enforceable and avoid unused layers.",
        when_to_use="The task changes imports, layers, package boundaries, or module ownership.",
        keywords=(
            "architecture",
            "boundary",
            "boundaries",
            "import rule",
            "module boundary",
            "layering",
            "dependency direction",
            "package structure",
        ),
        tags=("architecture", "boundaries", "imports", "layers"),
        domains=("architecture",),
        path_hints=("architecture", "boundaries"),
        stages=("plan", "implement", "review"),
        stacks=(),
        related_policies=("architecture.boundaries",),
        task_category="architecture",
        review_tool="guardian_check_architecture",
    ),
    _policy_group(
        id="policy.testing",
        name="Testing policies",
        area="engineering",
        summary="Record real check results, cover failure paths, and keep failing assertions visible.",
        when_to_use="The task adds, fixes, or plans tests, coverage, or verification evidence.",
        keywords=(
            "pytest",
            "unit test",
            "unit tests",
            "add tests",
            "test plan",
            "coverage",
            "regression test",
            "verification",
            "test suite",
        ),
        tags=("testing", "pytest", "coverage", "tests"),
        domains=("testing",),
        path_hints=("test_", "_test.", ".spec.", "/tests/", "tests/"),
        stages=("test", "verify", "verification"),
        stacks=("pytest",),
        related_policies=("general.testing",),
        task_category="testing",
        review_tool="guardian_plan_verification",
    ),
    _policy_group(
        id="policy.backend",
        name="Backend policies",
        area="engineering",
        summary="Typed backend changes, explicit failures, and stack rules for Python, FastAPI, and JavaScript.",
        when_to_use="The task changes an API, service, query, or backend module.",
        keywords=(
            "fastapi",
            "backend",
            "api route",
            "endpoint",
            "service layer",
            "database query",
            "pydantic",
            "sqlalchemy",
        ),
        tags=("backend", "api", "fastapi"),
        domains=("backend",),
        path_hints=("api/", "routes/", "services/", "backend/"),
        stages=("plan", "implement", "review"),
        stacks=("python", "fastapi", "django", "flask", "node"),
        related_policies=("backend.python", "backend.fastapi", "general.api"),
        task_category="feature",
        review_tool="guardian_review_changes",
    ),
    _policy_group(
        id="policy.frontend",
        name="Frontend policies",
        area="ui",
        summary="Accessible React and UI work, including keyboard use, labels, and visual craft checks.",
        when_to_use="The task changes a screen, component, accessibility rule, or frontend layout.",
        keywords=(
            "frontend",
            "react",
            "accessibility",
            "a11y",
            "wcag",
            "alt text",
            "keyboard",
            "color contrast",
            "colour contrast",
            "component",
            "responsive",
            "screen reader",
        ),
        tags=("frontend", "react", "a11y", "ui"),
        domains=("ui", "frontend"),
        path_hints=(".tsx", ".jsx", ".css", ".vue", "components/"),
        stages=("implement", "review", "design"),
        stacks=("react", "next", "vue", "frontend", "css"),
        related_policies=("frontend.react", "frontend.ui", "frontend.design"),
        task_category="ui",
        review_tool="guardian_review_ui",
    ),
    _policy_group(
        id="policy.performance",
        name="Performance policies",
        area="engineering",
        summary="Change a hot path only after a measurement names the bottleneck.",
        when_to_use="The task is about latency, query count, bundle size, or render cost.",
        keywords=(
            "performance",
            "latency",
            "slow",
            "n+1",
            "bundle",
            "render cost",
            "query count",
            "throughput",
        ),
        tags=("performance", "latency", "bundle"),
        domains=("performance",),
        path_hints=(),
        stages=("plan", "implement", "review", "verify"),
        stacks=(),
        related_policies=("performance.backend", "performance.api", "performance.frontend"),
        task_category="performance",
        review_tool="guardian_review_performance",
    ),
    _policy_group(
        id="policy.infrastructure",
        name="Infrastructure policies",
        area="engineering",
        summary="Containers, Kubernetes, databases, and deploy settings stay reviewable and least-privilege.",
        when_to_use="The task changes a Dockerfile, manifest, cluster, database host, or deploy config.",
        keywords=(
            "docker",
            "dockerfile",
            "kubernetes",
            "k8s",
            "helm",
            "manifest",
            "deployment yaml",
            "container",
            "terraform",
            "iam",
            "spend cap",
            "spend caps",
            "ci pipeline",
            "github actions",
        ),
        tags=("infrastructure", "docker", "kubernetes"),
        domains=("infrastructure",),
        path_hints=("dockerfile", "docker-compose", "k8s/", "helm/", "deploy/"),
        stages=("plan", "implement", "review"),
        stacks=("docker", "kubernetes", "railway"),
        related_policies=(
            "infrastructure.docker",
            "infrastructure.kubernetes",
            "infrastructure.iam-least-privilege",
            "infrastructure.spend-caps-and-rate-limits",
        ),
        policy_hints=(
            ("terraform", "infrastructure.iam-least-privilege"),
            ("iam", "infrastructure.iam-least-privilege"),
            ("spend cap", "infrastructure.spend-caps-and-rate-limits"),
            ("spend caps", "infrastructure.spend-caps-and-rate-limits"),
        ),
        task_category="infrastructure",
        review_tool="guardian_review_changes",
    ),
    _policy_group(
        id="policy.mcp",
        name="MCP policies",
        area="security",
        summary="An MCP server treats tool arguments and repository text as untrusted data.",
        when_to_use="The task designs or changes an MCP server, tool schema, or MCP auth boundary.",
        keywords=("mcp", "model context protocol", "mcp server", "tool schema", "mcp tool"),
        tags=("mcp",),
        domains=("mcp", "security"),
        path_hints=("mcp/",),
        stages=("plan", "implement", "review"),
        stacks=("mcp",),
        related_policies=("security.mcp",),
        task_category="mcp",
        review_tool="guardian_review_security",
    ),
    _policy_group(
        id="policy.compliance",
        name="Compliance policies",
        area="legal",
        summary="Consumer-protection checks for privacy, consent, billing copy, and deletion.",
        when_to_use="The task collects personal data, shows a price, sends marketing, or handles children's data.",
        keywords=(
            "privacy",
            "consent",
            "gdpr",
            "compliance",
            "personal data",
            "unsubscribe",
            "children",
            "privacy policy",
            "testimonial",
            "subscription",
            "free trial",
            "chatbot",
            "self-harm",
            "self harm",
            "pre launch",
            "pre-launch",
            "ccpa",
            "lawsuit",
            "cookie policy",
            "cookie banner",
            "terms of service",
            "refund policy",
            "dark pattern",
            "data minimization",
            "data minimisation",
            "business details",
            "stock image",
            "licensed media",
            "data deletion",
            "coppa",
            "cooling-off",
            "cooling off",
            "hidden fees",
            "unsubscribe link",
            "google fonts",
            "self-hosted fonts",
            "self hosted fonts",
            "gps",
            "exif",
            "location metadata",
            "checkout",
        ),
        tags=("compliance", "privacy", "consent"),
        domains=("legal", "compliance"),
        path_hints=("privacy", "consent"),
        stages=("plan", "implement", "review"),
        stacks=(),
        related_policies=(
            "compliance.privacy-policy-present",
            "privacy.transmission",
            "compliance.self-hosted-fonts",
            "compliance.upload-location-metadata",
        ),
        policy_hints=(
            ("google fonts", "compliance.self-hosted-fonts"),
            ("self-hosted fonts", "compliance.self-hosted-fonts"),
            ("gps", "compliance.upload-location-metadata"),
            ("location metadata", "compliance.upload-location-metadata"),
        ),
        task_category="compliance",
        review_tool="guardian_review_changes",
    ),
    _policy_group(
        id="policy.reliability",
        name="Reliability policies",
        area="engineering",
        summary="Failure behavior matches the declared system. A simple library does not get distributed-systems machinery.",
        when_to_use="The task changes retries, timeouts, health checks, or failure handling.",
        keywords=("reliability", "retry", "timeout", "health check", "failover", "circuit breaker"),
        tags=("reliability", "timeout", "retry"),
        domains=("reliability",),
        path_hints=(),
        stages=("plan", "implement", "review"),
        stacks=(),
        related_policies=("reliability.operations",),
        task_category="reliability",
        review_tool="guardian_review_reliability",
    ),
)


def route_catalog() -> tuple[RouteTarget, ...]:
    bundled = tuple(
        _bundled_target(entry, _BUNDLED_EXTRAS[entry.name])
        for entry in CATALOG
        if entry.name in _BUNDLED_EXTRAS
    )
    return bundled + POLICY_GROUPS


def _normalize(value: str) -> str:
    return " ".join(value.casefold().split())


def _tokens(value: str) -> frozenset[str]:
    return frozenset(token for token in _TOKEN.findall(value.casefold()) if token not in _STOPWORDS)


def _phrase_hit(haystack: str, phrase: str) -> bool:
    needle = phrase.casefold().strip()
    if not needle or not haystack:
        return False
    if " " in needle or "-" in needle or "." in needle or "+" in needle:
        return needle in haystack
    return re.search(rf"(?<![a-z0-9]){re.escape(needle)}(?![a-z0-9])", haystack) is not None


def _path_blob(paths: list[str]) -> str:
    return " ".join(path.replace("\\", "/").casefold() for path in paths)


def _score_target(
    target: RouteTarget,
    *,
    task_text: str,
    stack_text: str,
    path_text: str,
    stage_text: str,
    combined: str,
    task_tokens: frozenset[str],
) -> _Score | None:
    score = 0
    reasons: list[str] = []
    strong = 0
    hinted_policies: list[str] = []

    if _phrase_hit(combined, target.id) or _phrase_hit(combined, target.name):
        score += 20
        strong += 1
        reasons.append(f"The task names {target.id}.")

    for keyword in target.keywords:
        if _phrase_hit(combined, keyword):
            weight = 10 if (" " in keyword or "-" in keyword) else 7
            score += weight
            reasons.append(f"Matched keyword {keyword!r}.")
            if keyword not in _WEAK_KEYWORDS:
                strong += 1

    for tag in target.tags:
        if _phrase_hit(task_text, tag) or _phrase_hit(stack_text, tag) or tag in task_tokens:
            score += 6
            reasons.append(f"Matched tag {tag!r}.")
            if tag not in _WEAK_KEYWORDS:
                strong += 1

    for domain in target.domains:
        if _phrase_hit(task_text, domain) or domain in task_tokens:
            score += 6
            strong += 1
            reasons.append(f"Matched domain {domain!r}.")

    for hint in target.path_hints:
        if hint in path_text:
            score += 5
            reasons.append(f"File path hint {hint!r} matched.")
            if hint not in _GENERIC_PATH_HINTS:
                strong += 1

    if stage_text and any(_phrase_hit(stage_text, stage) for stage in target.stages):
        score += 3
        reasons.append(f"Stage {stage_text!r} fits this skill.")

    if stack_text and any(_phrase_hit(stack_text, stack) for stack in target.stacks):
        score += 3
        reasons.append("The declared stack fits this skill.")

    content_tokens = _tokens(f"{target.summary} {target.when_to_use} {target.name}")
    overlap = sorted(task_tokens & content_tokens)
    if overlap:
        gained = min(len(overlap), 3)
        score += gained
        reasons.append("Shared terms: " + ", ".join(overlap[:3]) + ".")

    for phrase, policy_id in target.policy_hints:
        if _phrase_hit(combined, phrase) and policy_id not in hinted_policies:
            hinted_policies.append(policy_id)

    if strong == 0 or score < _MIN_SCORE:
        return None

    related = list(hinted_policies)
    for policy_id in target.related_policies:
        if policy_id not in related:
            related.append(policy_id)
    return _Score(
        target=target,
        score=score,
        reasons=tuple(reasons[:6]),
        strong_signals=strong,
        related_policies=tuple(related[:_MAX_RELATED_POLICIES]),
    )


def _rank_key(item: _Score) -> tuple[int, int, int, str]:
    kind_rank = 0 if item.target.kind == "bundled_skill" else 1
    return (-item.score, -item.strong_signals, kind_rank, item.target.id)


def route_skills(request: RouteSkillsRequest) -> RouteSkillsResult:
    limit = clamp_limit(request.limit)
    task_text = _normalize(request.task)
    stack_text = _normalize(request.stack)
    stage_text = _normalize(request.stage)
    path_text = _path_blob(request.file_paths)
    combined = " ".join(part for part in (task_text, stack_text, path_text, stage_text) if part)
    task_tokens = _tokens(task_text)

    if not task_text:
        return RouteSkillsResult(
            matches=[],
            matched=False,
            limit=limit,
            fallback=_FALLBACK,
            limitations=list(_LIMITATIONS),
        )

    scored = [
        result
        for target in route_catalog()
        if (
            result := _score_target(
                target,
                task_text=task_text,
                stack_text=stack_text,
                path_text=path_text,
                stage_text=stage_text,
                combined=combined,
                task_tokens=task_tokens,
            )
        )
        is not None
    ]
    scored.sort(key=_rank_key)
    selected = scored[:limit]
    matches = [
        RoutedSkillMatch(
            id=item.target.id,
            name=item.target.name,
            kind=item.target.kind,
            area=item.target.area,
            score=item.score,
            reasons=list(item.reasons),
            summary=item.target.summary,
            when_to_use=item.target.when_to_use,
            related_policies=list(item.related_policies),
            load=RoutedSkillLoad(
                tool=item.target.load_tool,
                arguments={
                    **dict(item.target.load_arguments),
                    **(
                        {"task_description": request.task.strip()}
                        if item.target.kind == "bundled_skill"
                        else {}
                    ),
                },
                instruction=item.target.load_instruction,
            ),
        )
        for item in selected
    ]
    return RouteSkillsResult(
        matches=matches,
        matched=bool(matches),
        limit=limit,
        fallback=None if matches else _FALLBACK,
        limitations=list(_LIMITATIONS),
    )
