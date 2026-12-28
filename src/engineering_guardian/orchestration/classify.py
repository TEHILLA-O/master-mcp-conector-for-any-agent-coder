"""Classify a task from the description and profile. Keyword order is deliberate."""

import re

from engineering_guardian.models.contracts import ProjectProfile
from engineering_guardian.models.enums import ApplicationType
from engineering_guardian.policies.model import normalize_many

_SECURITY = (
    "injection",
    "xss",
    "csrf",
    "secret",
    "secrets",
    "vulnerab",
    "authentication",
    "authorization",
    "owasp",
    "bearer",
    "privilege",
    "login",
    "auth",
    "token",
    "csp",
)
# Specific vulnerability names. These route to security before the React UI
# heuristic, so "clickjacking on the payment button" is a security task.
_SECURITY_SPECIFIC = (
    "ssrf",
    "server side request forgery",
    "server-side request forgery",
    "clickjack",
    "path traversal",
    "directory traversal",
    "credential stuffing",
    "brute force",
    "account takeover",
    "session hijack",
    "impersonat",
    "user emulation",
    "log in as user",
    "login as user",
    "subdomain takeover",
    "dangling dns",
    "dangling cname",
    "source map",
    "sourcemap",
    ".git folder",
    ".git directory",
    "exposed .git",
    "polyfill.io",
    "supply chain",
    "sms pumping",
    "toll fraud",
    "race condition",
    "toctou",
    "double spend",
    "open database",
    "exposed database",
    "open redis",
    "openredis",
    "row level security",
    "supabase storage",
    "storage bucket polic",
    "security header",
    "content security policy",
    "content-security-policy",
    "x-frame-options",
    "price tamper",
    "client side price",
    "client-side price",
    "trusted price",
    "paywall",
    "jailbreak",
    "security review",
    "security audit",
    "pentest",
    "penetration test",
    "prototype pollution",
    "math.random",
    "open redirect",
    "webhook signature",
    "graphql depth",
    "query depth",
    "seeded admin",
    "test admin",
    "coupon reuse",
    "promo code",
    "otp brute",
    "login code",
    "exposed api key",
    "payment webhook",
)
# Short tokens that only count as whole words, so "postgresql" is not "sql".
_SECURITY_WORDS = re.compile(r"\b(sql|xss|csrf|jwt|idor|rce|xxe|cve|auth|csp|login|token)\b")
_PERFORMANCE = ("slow", "latency", "n+1", "performance", "query count", "bundle", "render cost")
_UI = (
    "accessibility",
    "a11y",
    "wcag",
    "responsive",
    "viewport",
    "alt text",
    "screen reader",
    "layout",
)
_INFRA = (
    "kubernetes",
    "k8s",
    "helm",
    "dockerfile",
    "manifest",
    "deployment",
    "terraform",
    "spend cap",
    "spend-cap",
    "ci pipeline",
    "github actions",
)
_MCP = ("mcp", "model context protocol")
_WORKFLOW = (
    "every merge",
    "repeatedly",
    "every time",
    "the same workflow",
    "repeated workflow",
    "before every",
)
_TESTING = ("pytest", "unit test", "add tests", "test plan", "coverage")
_DOCS = ("documentation", "readme", "changelog")
_BUG = ("bug", "regression", "broken")
_REFACTOR = ("refactor", "cleanup", "rename")
_COMPLIANCE = (
    "compliance",
    "privacy",
    "gdpr",
    "ccpa",
    "consent",
    "cookie",
    "checkout",
    "legal",
    "terms of service",
    "privacy policy",
    "self-hosted font",
    "self hosted font",
    "google fonts",
    "fonts.googleapis",
    "gps",
    "exif",
    "location metadata",
    "unsubscribe",
    "personal data",
)
_API = ("api route", "api endpoint", "openapi", "rest api", "graphql api")
_ARCHITECTURE = (
    "architecture",
    "module boundary",
    "module boundaries",
    "layering",
    "dependency direction",
    "package structure",
)
_MIGRATION = (
    "migration",
    "migrate",
    "schema migration",
    "database schema",
    "alter table",
)
_RELIABILITY = ("reliability", "retry", "timeout", "health check", "failover", "circuit breaker")
_STEMS = frozenset(
    {
        "vulnerab",
        "clickjack",
        "impersonat",
        "storage bucket polic",
    }
)


def _word(text: str, word: str) -> bool:
    if word in _STEMS or word.endswith("polic"):
        return re.search(rf"\b{re.escape(word)}", text) is not None
    if " " in word or "-" in word or "." in word:
        return re.search(rf"(?<![a-z0-9]){re.escape(word)}", text) is not None
    return re.search(rf"\b{re.escape(word)}\b", text) is not None


def _has(text: str, words: tuple[str, ...]) -> bool:
    return any(_word(text, word) for word in words)


def classify_task(description: str, profile: ProjectProfile) -> str:
    text = description.casefold()
    frameworks = normalize_many(profile.frameworks)
    if profile.application_type is ApplicationType.MCP or _has(text, _MCP):
        return "mcp"
    if _has(text, _MIGRATION):
        return "migration"
    if _has(text, _INFRA) or profile.application_type is ApplicationType.INFRASTRUCTURE:
        return "infrastructure"
    if _has(text, _SECURITY_SPECIFIC):
        return "security"
    if _has(text, _SECURITY) or _SECURITY_WORDS.search(text):
        return "security"
    if _has(text, _COMPLIANCE):
        return "compliance"
    if _has(text, _ARCHITECTURE):
        return "architecture"
    if _has(text, _UI):
        return "ui"
    if "react" in frameworks and _has(text, ("dashboard", "css", "button", "mobile")):
        return "ui"
    if _has(text, _API):
        return "api"
    if _has(text, _RELIABILITY):
        return "reliability"
    if _has(text, _PERFORMANCE) or "rerender" in text or "re-render" in text:
        return "performance"
    if _has(text, _WORKFLOW):
        return "workflow"
    if _has(text, _TESTING):
        return "testing"
    if _has(text, _DOCS) and not _has(text, ("implement", "fix", "bug")):
        return "documentation"
    if _has(text, _BUG):
        return "bugfix"
    if _has(text, _REFACTOR):
        return "refactor"
    return "feature"
