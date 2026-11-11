"""Tools the coding agent may run when they are already installed.

Guardian does not install them and does not invent their output.
"""


def selected_tools(
    languages: frozenset[str],
    frameworks: frozenset[str],
    deployments: frozenset[str],
) -> list[str]:
    """Return the relevant local tools for this stack, in a stable order."""

    chosen: list[str] = []

    def add(name: str) -> None:
        if name not in chosen:
            chosen.append(name)

    if "python" in languages or "fastapi" in frameworks:
        for name in ("ruff", "mypy", "bandit", "pip-audit", "pytest", "coverage"):
            add(name)
    if "typescript" in languages or "javascript" in languages or "react" in frameworks:
        for name in ("eslint", "vitest"):
            add(name)
    if "typescript" in languages:
        add("tsc")
    if "javascript" in languages or "typescript" in languages:
        add("npm-audit")
    if "react" in frameworks or "web" in frameworks:
        add("playwright")
    if "terraform" in frameworks or "terraform" in deployments:
        add("terraform-validate")
    if "kubernetes" in frameworks or "kubernetes" in deployments:
        add("kubectl-dry-run")
    add("secret-scan")
    return chosen


def efficiency_notes() -> list[str]:
    return [
        "Send a diff and summary detail before full policy text.",
        "Required security and correctness checks are not dropped to save tokens.",
        "Review cycles stay bounded by the plan's max_fix_cycles.",
    ]
