"""Classify a task from the description and profile. Keyword order is deliberate."""

from engineering_guardian.models.contracts import ProjectProfile
from engineering_guardian.models.enums import ApplicationType
from engineering_guardian.policies.model import normalize_many

_SECURITY = (
    "sql",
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
    if _has(text, _UI) or (
        "react" in frameworks and _has(text, ("dashboard", "css", "button", "mobile"))
    ):
        return "ui"
    if _has(text, _SECURITY):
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
