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
    "vulnerab",
    "authentication",
    "authorization",
    "owasp",
    "bearer",
    "privilege",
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
)
# Short tokens that only count as whole words, so "postgresql" is not "sql".
_SECURITY_WORDS = re.compile(r"\b(sql|xss|csrf|jwt|idor|rce|xxe|cve)\b")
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
_INFRA = ("kubernetes", "k8s", "helm", "dockerfile", "manifest", "deployment")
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


def _has(text: str, words: tuple[str, ...]) -> bool:
    return any(word in text for word in words)


def classify_task(description: str, profile: ProjectProfile) -> str:
    text = description.casefold()
    frameworks = normalize_many(profile.frameworks)
    if profile.application_type is ApplicationType.MCP or _has(text, _MCP):
        return "mcp"
    if _has(text, _INFRA) or profile.application_type is ApplicationType.INFRASTRUCTURE:
        return "infrastructure"
    if _has(text, _UI):
        return "ui"
    if _has(text, _SECURITY_SPECIFIC):
        return "security"
    if "react" in frameworks and _has(text, ("dashboard", "css", "button", "mobile")):
        return "ui"
    if _has(text, _SECURITY) or _SECURITY_WORDS.search(text):
        return "security"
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
