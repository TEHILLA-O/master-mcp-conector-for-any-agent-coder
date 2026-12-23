"""Architecture rules justified by the declared stack, plus cycle detection."""

import hashlib
from dataclasses import dataclass

from engineering_guardian.models.assurance import ArchitectureRuleModel, ImportEdgeModel
from engineering_guardian.models.contracts import Finding, ProjectProfile
from engineering_guardian.models.enums import (
    ApplicationType,
    Confidence,
    FindingOrigin,
    Severity,
)
from engineering_guardian.policies.model import normalize_many
from engineering_guardian.reporting.redaction import Redactor

_LIMIT = "The rule was evaluated only against the import edges in this request."


@dataclass(frozen=True)
class _Rule:
    rule_id: str
    importer_prefix: str
    forbidden_import_prefix: str
    reason: str


def suggest_rules(project: ProjectProfile) -> tuple[list[_Rule], list[str]]:
    """Suggest boundaries the declared shape needs. A library gets none."""

    frameworks = normalize_many(project.frameworks)
    constraints = normalize_many(project.constraints)
    notes: list[str] = []
    if project.application_type is ApplicationType.LIBRARY and "react" not in frameworks:
        return [], [
            "No architecture rule was added. A library without a UI or transport boundary does not need one."
        ]
    rules: list[_Rule] = []
    if "react" in frameworks:
        rules.append(
            _Rule(
                "ui-no-database",
                "components/",
                "db",
                "UI components must not import the database package.",
            )
        )
        rules.append(
            _Rule(
                "ui-no-sqlalchemy",
                "components/",
                "sqlalchemy",
                "UI components must not import the database implementation.",
            )
        )
    if project.application_type in {ApplicationType.API, ApplicationType.SERVICE} and (
        "fastapi" in frameworks or "django" in frameworks
    ):
        rules.append(
            _Rule(
                "domain-no-transport",
                "domain/",
                "fastapi" if "fastapi" in frameworks else "django",
                "Business logic under domain/ must not depend on the HTTP framework.",
            )
        )
    for item in sorted(constraints):
        if item.startswith("isolate-sdk:"):
            sdk = item.split(":", 1)[1]
            if sdk:
                rules.append(
                    _Rule(
                        f"isolate-{sdk}",
                        "domain/",
                        sdk,
                        f"Domain code must reach {sdk} through an interface, not a direct import.",
                    )
                )
    if not rules:
        notes.append(
            "No architecture rule was added. The declared stack does not show a boundary that needs one."
        )
    else:
        notes.append(
            "These rules are proposals until the project adopts them. They are not applied to unrelated modules."
        )
    return rules, notes


def evaluate_architecture(
    project: ProjectProfile,
    edges: list[ImportEdgeModel],
    redactor: Redactor,
) -> tuple[list[ArchitectureRuleModel], list[Finding], list[str]]:
    rules, notes = suggest_rules(project)
    findings: list[Finding] = []
    for rule in rules:
        for edge in edges:
            importer = _slash(edge.importer)
            imported = edge.imported.strip()
            if _imports(importer, imported, rule):
                findings.append(_violation(rule, importer, imported, redactor))
    for cycle in _cycles([(_slash(edge.importer), edge.imported.strip()) for edge in edges]):
        findings.append(_cycle_finding(cycle, redactor))
    models = [
        ArchitectureRuleModel(
            rule_id=rule.rule_id,
            importer_prefix=rule.importer_prefix,
            forbidden_import_prefix=rule.forbidden_import_prefix,
            reason=rule.reason,
        )
        for rule in rules
    ]
    return models, findings, notes


def _slash(path: str) -> str:
    return path.replace("\\", "/")


def _imports(importer: str, imported: str, rule: _Rule) -> bool:
    prefix = rule.importer_prefix
    if importer != prefix.rstrip("/") and not importer.startswith(prefix):
        return False
    forbidden = rule.forbidden_import_prefix
    return (
        imported == forbidden
        or imported.startswith(forbidden + ".")
        or imported.startswith(forbidden + "/")
    )


def _violation(rule: _Rule, importer: str, imported: str, redactor: Redactor) -> Finding:
    excerpt = redactor.clean(f"{importer} imports {imported}")
    digest = hashlib.sha256(f"{rule.rule_id}|{excerpt}".encode()).hexdigest()[:10]
    return Finding(
        id=f"F-{rule.rule_id}-{digest}",
        severity=Severity.HIGH,
        category="architecture",
        file=importer,
        line=None,
        evidence=excerpt,
        explanation=rule.reason,
        recommended_fix="Move the import behind the module that is allowed to own that dependency.",
        verification="Re-submit the import edges after the import is removed.",
        confidence=Confidence.HIGH,
        limitations=_LIMIT,
        origin=FindingOrigin.DETERMINISTIC,
        policy_id="architecture.boundaries",
        policy_ids=["architecture.boundaries"],
    )


def _cycle_finding(cycle: str, redactor: Redactor) -> Finding:
    excerpt = redactor.clean(cycle)
    digest = hashlib.sha256(excerpt.encode()).hexdigest()[:10]
    return Finding(
        id=f"F-import-cycle-{digest}",
        severity=Severity.MEDIUM,
        category="architecture",
        file=None,
        line=None,
        evidence=excerpt,
        explanation="The submitted import edges contain a cycle.",
        recommended_fix="Break the cycle by moving the shared type to a module both sides can import.",
        verification="Re-submit the edges and confirm this cycle is gone.",
        confidence=Confidence.HIGH,
        limitations=_LIMIT,
        origin=FindingOrigin.DETERMINISTIC,
        policy_id="architecture.boundaries",
        policy_ids=["architecture.boundaries"],
    )


def _cycles(edges: list[tuple[str, str]]) -> list[str]:
    graph: dict[str, set[str]] = {}
    for src, dst in edges:
        graph.setdefault(src, set()).add(dst)
        graph.setdefault(dst, set())
    found: list[str] = []
    visiting: list[str] = []
    state: dict[str, int] = {}

    def walk(node: str) -> None:
        state[node] = 1
        visiting.append(node)
        for nxt in sorted(graph.get(node, ())):
            if state.get(nxt) == 1 and nxt in visiting:
                rendered = " -> ".join([*visiting[visiting.index(nxt) :], nxt])
                if rendered not in found:
                    found.append(rendered)
            elif state.get(nxt, 0) == 0:
                walk(nxt)
        visiting.pop()
        state[node] = 2

    for node in sorted(graph):
        if state.get(node, 0) == 0:
            walk(node)
    return found[:10]
