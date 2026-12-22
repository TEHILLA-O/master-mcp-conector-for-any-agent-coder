"""Policy metadata, conflict detection, and precedence.

Detection reports a conflict. It does not edit a policy.
"""

import re
from dataclasses import dataclass

from engineering_guardian.models.assurance import PolicyConflictModel

_PYTHON = re.compile(r"python\s*(==|>=|<=|>|<)\s*(\d+)\.(\d+)")

PRECEDENCE = (
    "Trusted user instructions and host security restrictions",
    "Explicit project constraints",
    "Security requirements",
    "Compatibility constraints",
    "Generic guidance",
)


@dataclass(frozen=True)
class PolicyRecord:
    policy_id: str
    owner: str
    severity: str
    scope: str
    activation: str
    verification: str
    references: tuple[str, ...]
    compatibility: str
    history: tuple[str, ...]


def describe(policy_id: str) -> PolicyRecord:
    specific = _RECORDS.get(policy_id)
    if specific is not None:
        return specific
    return PolicyRecord(
        policy_id=policy_id,
        owner="engineering-guardian",
        severity="MEDIUM",
        scope="The selectors on the policy record.",
        activation="When policy selection includes this id.",
        verification="The gate named by the policy's verification list.",
        references=(),
        compatibility="",
        history=(
            "2026.11.0 initial catalog",
            "2026.11.1 assurance gates added around the existing record",
        ),
    )


def detect_conflicts(
    constraints: list[str],
    policy_ids: list[str],
    extra_compatibility: dict[str, str],
) -> tuple[list[PolicyConflictModel], list[str]]:
    """Return conflicts and the ids that have no safe automatic resolution."""

    ids = set(policy_ids)
    conflicts: list[PolicyConflictModel] = []
    compatibility = {policy_id: describe(policy_id).compatibility for policy_id in ids}
    compatibility.update(extra_compatibility)
    for constraint in constraints:
        for policy_id, spec in sorted(compatibility.items()):
            if spec and _python_conflict(constraint, spec):
                conflicts.append(
                    PolicyConflictModel(
                        left=constraint,
                        right=policy_id,
                        blocking=True,
                        precedence="Explicit project constraints beat a policy runtime assumption.",
                        resolution=(
                            "No safe automatic resolution. Keep the project runtime and "
                            "do not rewrite the policy in this call."
                        ),
                    )
                )
    if any(item.startswith("design-system:") for item in constraints) and "frontend.ui" in ids:
        conflicts.append(
            PolicyConflictModel(
                left="project design system",
                right="frontend.ui",
                blocking=False,
                precedence="The project design system wins where it already specifies a token or component.",
                resolution="Use generic UI guidance only for a decision the design system does not cover.",
            )
        )
    if any(item.startswith("design-system:") for item in constraints) and (
        "frontend.design-engineering" in ids
    ):
        conflicts.append(
            PolicyConflictModel(
                left="project design system",
                right="frontend.design-engineering",
                blocking=False,
                precedence=(
                    "The project design system wins where it already specifies motion, components, or tokens."
                ),
                resolution=(
                    "Use design-engineering guidance for a decision the design system does not cover. "
                    "A primitive from that system wins where it fits."
                ),
            )
        )
    if "compat:legacy-api" in constraints and "general.api" in ids:
        conflicts.append(
            PolicyConflictModel(
                left="compat:legacy-api",
                right="general.api",
                blocking=False,
                precedence="A declared backward-compatibility constraint beats generic API style.",
                resolution="Keep the legacy contract. Apply generic API rules only to new operations.",
            )
        )
    if "prefer-speed-over-validation" in constraints and any(
        policy_id.startswith("security.") for policy_id in ids
    ):
        conflicts.append(
            PolicyConflictModel(
                left="prefer-speed-over-validation",
                right="security requirements",
                blocking=True,
                precedence="Security requirements beat a performance preference.",
                resolution=(
                    "No safe automatic resolution. Validation is not removed to satisfy the preference."
                ),
            )
        )
    unresolved = [item.right for item in conflicts if item.blocking]
    return conflicts, unresolved


def _python_conflict(constraint: str, spec: str) -> bool:
    project = _PYTHON.search(constraint.replace(" ", ""))
    required = _PYTHON.search(spec.replace(" ", ""))
    if project is None or required is None:
        return False
    pop, project_version = project.group(1), (int(project.group(2)), int(project.group(3)))
    rop, required_version = required.group(1), (int(required.group(2)), int(required.group(3)))
    if pop == "==" and rop == ">=":
        return project_version < required_version
    if pop == "==" and rop == "==":
        return project_version != required_version
    if pop == ">=" and rop == ">=":
        return project_version < required_version
    return False


_RECORDS = {
    "backend.python": PolicyRecord(
        policy_id="backend.python",
        owner="engineering-guardian",
        severity="MEDIUM",
        scope="Python services and libraries.",
        activation="The project declares Python.",
        verification="pytest, ruff, and mypy or pyright when the gate applies.",
        references=("PEP 8",),
        compatibility="python>=3.11",
        history=(
            "2026.11.0 initial Python baseline",
            "2026.11.1 evidence protocol required at HIGH and CRITICAL",
        ),
    ),
    "frontend.ui-slop-workflow": PolicyRecord(
        policy_id="frontend.ui-slop-workflow",
        owner="engineering-guardian",
        severity="RECOMMENDED",
        scope="User-facing web, frontend, and React visual polish.",
        activation="When policy selection includes this id.",
        verification="A three-step review note covering design direction, refinement, and purposeful animation.",
        references=(
            "Impeccable, https://impeccable.style/",
            "Better Interface Skills, https://github.com/jakubkrehel/skills",
            "Emil Kowalski skills, https://github.com/emilkowalski/skills",
        ),
        compatibility="",
        history=("2026.12.7 UI slop workflow added from The Coding Sloth video e4fd9cG3N2Q",),
    ),
    "frontend.design-engineering": PolicyRecord(
        policy_id="frontend.design-engineering",
        owner="engineering-guardian",
        severity="MEDIUM",
        scope="Web, frontend, and React interaction and motion.",
        activation="When policy selection includes this id.",
        verification="A Before, After, and Why table plus a browser pass of the changed motion.",
        references=(
            "Emil Kowalski, emil-design-eng, https://github.com/emilkowalski/skills (MIT License)",
        ),
        compatibility="",
        history=(
            "2026.11.2 design-engineering rules added from Emil Kowalski's emil-design-eng skill",
        ),
    ),
    "security.backend": PolicyRecord(
        policy_id="security.backend",
        owner="engineering-guardian",
        severity="HIGH",
        scope="API, service, web, and MCP backends.",
        activation="The project is one of those application types.",
        verification="Security review plus a scanner diff when the risk requires it.",
        references=("OWASP ASVS",),
        compatibility="",
        history=("2026.11.0 initial backend security record",),
    ),
}
