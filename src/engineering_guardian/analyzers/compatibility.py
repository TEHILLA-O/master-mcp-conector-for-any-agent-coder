"""Compare submitted API shapes and flag destructive SQL. No database is contacted."""

import hashlib
import re

from engineering_guardian.models.assurance import RouteShape
from engineering_guardian.models.contracts import Finding
from engineering_guardian.models.enums import Confidence, FindingOrigin, Severity
from engineering_guardian.reporting.redaction import Redactor

_DROP = re.compile(r"(?i)\b(drop\s+table|drop\s+column|truncate\s+table)\b")
_ROLLBACK = re.compile(r"(?i)\b(rollback|backup|expand|contract)\b")

_SEQUENCE = [
    "Verify the current contract against a consumer test before changing it.",
    "Write the migration and the rollback or expand-then-contract plan.",
    "Deploy in an order that keeps current clients working.",
    "Add regression tests for the old and new contract.",
]

LIMITATIONS = [
    "Only the routes and SQL in the request were compared.",
    "A missing route on one side is a breaking change only when both lists were submitted.",
    "Guardian does not apply a migration.",
]


def review_compatibility(
    before: list[RouteShape],
    after: list[RouteShape],
    migration_sql: str,
    redactor: Redactor,
) -> tuple[list[str], list[Finding], list[str]]:
    breaking: list[str] = []
    findings: list[Finding] = []
    if before or after:
        breaking.extend(_route_breaks(before, after))
    if migration_sql.strip():
        finding = _migration_finding(migration_sql, redactor)
        if finding is not None:
            findings.append(finding)
            breaking.append(finding.explanation)
    sequence = list(_SEQUENCE) if breaking else []
    return breaking, findings, sequence


def _route_breaks(before: list[RouteShape], after: list[RouteShape]) -> list[str]:
    def key(route: RouteShape) -> tuple[str, str]:
        return (route.method.upper(), route.path)

    previous = {key(route): route for route in before}
    current = {key(route): route for route in after}
    changes: list[str] = []
    for identity in sorted(set(previous) - set(current)):
        method, path = identity
        changes.append(f"Removed {method} {path}.")
    for identity, route in sorted(current.items()):
        earlier = previous.get(identity)
        if earlier is None:
            continue
        removed = sorted(set(earlier.response_fields) - set(route.response_fields))
        if removed:
            method, path = identity
            changes.append(f"{method} {path} dropped response fields: {', '.join(removed)}.")
    return changes


def _migration_finding(sql: str, redactor: Redactor) -> Finding | None:
    if not _DROP.search(sql):
        return None
    has_plan = _ROLLBACK.search(sql) is not None
    excerpt = redactor.clean(" ".join(sql.split()))
    if len(excerpt) > 160:
        excerpt = excerpt[:157] + "..."
    digest = hashlib.sha256(excerpt.encode()).hexdigest()[:10]
    if has_plan:
        explanation = (
            "The migration drops or truncates data and mentions a backup or rollback. "
            "Review that plan before running it."
        )
        severity = Severity.MEDIUM
    else:
        explanation = (
            "The migration drops or truncates data and does not mention a backup or rollback. "
            "Do not run it until that plan exists."
        )
        severity = Severity.HIGH
    return Finding(
        id=f"F-destructive-migration-{digest}",
        severity=severity,
        category="data",
        file=None,
        line=None,
        evidence=excerpt,
        explanation=explanation,
        recommended_fix="Add a backup and a rollback, or change the migration so existing rows survive.",
        verification="Review the migration on a copy of the data and confirm the rollback restores it.",
        confidence=Confidence.HIGH,
        limitations="The SQL text was scanned for drop and truncate statements. Other destructive forms may be absent.",
        origin=FindingOrigin.DETERMINISTIC,
        policy_id="evolution.data",
        policy_ids=["evolution.data"],
    )
