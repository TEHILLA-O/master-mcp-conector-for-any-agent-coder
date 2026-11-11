"""Evidence-based quality gates. A narrative summary is not evidence."""

from collections.abc import Sequence
from dataclasses import dataclass

from engineering_guardian.models.contracts import QualityGateResult, VerificationEvidence
from engineering_guardian.models.enums import (
    RISK_RANK,
    CheckStatus,
    DataSensitivity,
    ReadinessStatus,
    RiskLevel,
)
from engineering_guardian.policies.model import normalize_many, normalize_token
from engineering_guardian.reporting.redaction import Redactor
from engineering_guardian.verification.trust import (
    effective_status,
    integrity_from_records,
    revision_problem,
)

_UI_APPS = frozenset({"web", "frontend"})
_TYPED = frozenset({"python", "typescript"})
_DOCS = frozenset({"documentation"})


@dataclass(frozen=True)
class GateQuery:
    risk: RiskLevel
    category: str
    languages: frozenset[str]
    frameworks: frozenset[str]
    application_type: str
    sensitivity: DataSensitivity
    constraints: frozenset[str] = frozenset()


@dataclass(frozen=True)
class GateSpec:
    gate_id: str
    title: str
    aliases: frozenset[str]

    def applicable(self, query: GateQuery) -> bool:
        gate = self.gate_id
        if gate == "evidence_integrity":
            return query.risk in {RiskLevel.HIGH, RiskLevel.CRITICAL}
        if gate == "no_new_critical_vulnerabilities":
            return query.category in {"security", "mcp"} or query.risk is RiskLevel.CRITICAL
        if gate == "no_unexpected_regressions":
            return query.category == "bugfix" or "regression-baseline" in query.constraints
        if gate == "architecture_conformance":
            return query.category == "architecture" or any(
                item.startswith("architecture:") for item in query.constraints
            )
        if gate == "api_compatibility":
            return (
                query.category in {"api", "migration"} or "api-compatibility" in query.constraints
            )
        if gate == "data_migration_safety":
            return query.category == "migration" or "migration" in query.constraints
        if gate == "production_reliability":
            return (
                query.risk is RiskLevel.CRITICAL
                or query.category in {"infrastructure", "reliability"}
                or "kubernetes" in query.frameworks
            )
        if gate == "privacy_compliance":
            return query.sensitivity in {DataSensitivity.CONFIDENTIAL, DataSensitivity.REGULATED}
        if gate == "visual_verification":
            return (
                query.application_type in _UI_APPS
                or "react" in query.frameworks
                or query.category == "ui"
            )
        if gate == "policy_consistency":
            return bool(query.constraints)
        if self.gate_id == "type_checking":
            return bool(query.languages & _TYPED)
        if self.gate_id == "accessibility":
            return (
                query.application_type in _UI_APPS
                or "react" in query.frameworks
                or query.category == "ui"
            )
        if self.gate_id == "performance_budget":
            return query.category == "performance" or query.risk in {
                RiskLevel.HIGH,
                RiskLevel.CRITICAL,
            }
        if self.gate_id == "build_validation":
            return query.category not in _DOCS | {"workflow"}
        if self.gate_id == "regression_checks":
            return query.risk in {RiskLevel.HIGH, RiskLevel.CRITICAL} or query.category in {
                "bugfix",
                "ui",
                "feature",
            }
        if self.gate_id == "correctness_tests":
            return query.category not in _DOCS
        if self.gate_id == "linting":
            return query.category not in _DOCS
        if self.gate_id == "changed_file_review":
            return query.category not in _DOCS and query.risk != RiskLevel.LOW
        return True

    def required(self, query: GateQuery) -> bool:
        if not self.applicable(query):
            return False
        risk = query.risk
        if self.gate_id in {"required_functionality", "correctness_tests", "linting"}:
            return True
        if self.gate_id == "security_requirements":
            return (
                RISK_RANK[risk] >= RISK_RANK[RiskLevel.MEDIUM]
                or query.category in {"security", "mcp"}
                or query.sensitivity in {DataSensitivity.CONFIDENTIAL, DataSensitivity.REGULATED}
            )
        if self.gate_id == "type_checking":
            return RISK_RANK[risk] >= RISK_RANK[RiskLevel.MEDIUM]
        if self.gate_id == "changed_file_review":
            return True
        if self.gate_id in {"build_validation", "regression_checks"}:
            return RISK_RANK[risk] >= RISK_RANK[RiskLevel.HIGH]
        if self.gate_id == "performance_budget":
            return query.category == "performance" or risk == RiskLevel.CRITICAL
        if self.gate_id == "accessibility":
            return RISK_RANK[risk] >= RISK_RANK[RiskLevel.MEDIUM]
        return self.gate_id in {
            "evidence_integrity",
            "no_new_critical_vulnerabilities",
            "no_unexpected_regressions",
            "architecture_conformance",
            "api_compatibility",
            "data_migration_safety",
            "production_reliability",
            "privacy_compliance",
            "visual_verification",
            "policy_consistency",
        }


GATES: tuple[GateSpec, ...] = (
    GateSpec(
        "required_functionality",
        "Required functionality",
        frozenset({"functionality", "required_functionality", "acceptance"}),
    ),
    GateSpec(
        "correctness_tests",
        "Correctness tests",
        frozenset({"tests", "pytest", "unit_tests", "vitest", "jest", "npm_test"}),
    ),
    GateSpec(
        "security_requirements",
        "Security requirements",
        frozenset(
            {
                "security",
                "security_review",
                "bandit",
                "pip_audit",
                "npm_audit",
                "semgrep",
                "manifest_review",
            }
        ),
    ),
    GateSpec("type_checking", "Type checking", frozenset({"typecheck", "mypy", "pyright", "tsc"})),
    GateSpec("linting", "Linting", frozenset({"lint", "ruff", "eslint"})),
    GateSpec(
        "build_validation", "Build validation", frozenset({"build", "compile", "docker_build"})
    ),
    GateSpec(
        "regression_checks", "Regression checks", frozenset({"regression", "e2e", "playwright"})
    ),
    GateSpec(
        "performance_budget",
        "Performance budget",
        frozenset({"performance", "lighthouse", "k6", "locust"}),
    ),
    GateSpec("accessibility", "Accessibility", frozenset({"accessibility", "axe", "wcag"})),
    GateSpec(
        "changed_file_review",
        "Review of changed files",
        frozenset({"code_review", "diff_review", "guardian_review"}),
    ),
    GateSpec(
        "evidence_integrity",
        "Evidence integrity",
        frozenset({"evidence_integrity", "attestation"}),
    ),
    GateSpec(
        "no_new_critical_vulnerabilities",
        "No new critical vulnerabilities",
        frozenset({"vulnerability_diff", "no_new_critical", "scanner_diff"}),
    ),
    GateSpec(
        "no_unexpected_regressions",
        "No unexpected regressions",
        frozenset({"regression_diff", "baseline_tests"}),
    ),
    GateSpec(
        "architecture_conformance",
        "Architecture conformance",
        frozenset({"architecture_fitness", "architecture_conformance"}),
    ),
    GateSpec(
        "api_compatibility",
        "API compatibility",
        frozenset({"api_contract", "api_compatibility"}),
    ),
    GateSpec(
        "data_migration_safety",
        "Data migration safety",
        frozenset({"migration_safety", "data_migration"}),
    ),
    GateSpec(
        "production_reliability",
        "Production reliability",
        frozenset({"reliability_review", "production_reliability"}),
    ),
    GateSpec(
        "privacy_compliance",
        "Privacy compliance",
        frozenset({"privacy_review", "privacy_compliance"}),
    ),
    GateSpec(
        "visual_verification",
        "Visual verification",
        frozenset({"visual_review", "browser_review"}),
    ),
    GateSpec(
        "policy_consistency",
        "Policy consistency",
        frozenset({"policy_review", "policy_consistency"}),
    ),
)

_ALIAS_TO_GATE = {alias: spec.gate_id for spec in GATES for alias in spec.aliases}


def gate_query_from_parts(
    *,
    risk: RiskLevel,
    category: str,
    languages: list[str],
    frameworks: list[str],
    application_type: str,
    sensitivity: DataSensitivity,
    constraints: list[str] | None = None,
) -> GateQuery:
    return GateQuery(
        risk=risk,
        category=normalize_token(category) if category else "feature",
        languages=normalize_many(languages),
        frameworks=normalize_many(frameworks),
        application_type=normalize_token(application_type),
        sensitivity=sensitivity,
        constraints=normalize_many(constraints or []),
    )


def _normalize_check(name: str) -> str:
    return name.strip().casefold().replace("-", "_").replace(" ", "_")


def _status_group(statuses: Sequence[CheckStatus]) -> CheckStatus:
    meaningful = [
        status
        for status in statuses
        if status not in {CheckStatus.NOT_RUN, CheckStatus.NOT_APPLICABLE}
    ]
    if not meaningful:
        return CheckStatus.NOT_RUN
    if CheckStatus.PASS in meaningful and CheckStatus.FAIL in meaningful:
        return CheckStatus.INCONCLUSIVE
    if CheckStatus.FAIL in meaningful:
        return CheckStatus.FAIL
    if CheckStatus.INCONCLUSIVE in meaningful:
        return CheckStatus.INCONCLUSIVE
    if all(status == CheckStatus.PASS for status in meaningful):
        return CheckStatus.PASS
    return CheckStatus.INCONCLUSIVE


def evaluate_gates(
    evidence: Sequence[VerificationEvidence],
    query: GateQuery,
    redactor: Redactor,
    expected_revision: str = "",
) -> tuple[list[QualityGateResult], list[str], list[str]]:
    """Return gate results, conflict descriptions, and checks that matched no gate."""

    grouped: dict[str, list[VerificationEvidence]] = {spec.gate_id: [] for spec in GATES}
    unmatched: list[str] = []
    for item in evidence:
        gate_id = _ALIAS_TO_GATE.get(_normalize_check(item.check_name))
        if gate_id is None:
            unmatched.append(item.check_name)
            continue
        grouped[gate_id].append(item)

    conflicts: list[str] = []
    problem = redactor.clean(revision_problem(evidence, expected_revision))
    if problem:
        conflicts.append(problem)
    for item in evidence:
        if item.exit_code not in (None, 0) and item.status is CheckStatus.PASS:
            conflicts.append(f"{item.check_name} says PASS but exit code is {item.exit_code}.")
        if item.exit_code == 0 and item.status is CheckStatus.FAIL:
            conflicts.append(f"{item.check_name} says FAIL but exit code is 0.")

    results: list[QualityGateResult] = []
    for spec in GATES:
        applicable = spec.applicable(query)
        required = spec.required(query)
        items = grouped[spec.gate_id]
        if not applicable:
            status = CheckStatus.NOT_APPLICABLE
            explanation = "This gate does not apply to the stated project and task."
        elif spec.gate_id == "evidence_integrity":
            status, explanation = integrity_from_records(evidence, query.risk, problem)
            explanation = (
                explanation + " A record named evidence_integrity does not replace this check."
            )
        elif not items:
            status = CheckStatus.NOT_RUN
            explanation = "No evidence was submitted for this gate."
        else:
            raw_statuses = [item.status for item in items]
            statuses = [effective_status(item, query.risk) for item in items]
            if CheckStatus.PASS in raw_statuses and CheckStatus.FAIL in raw_statuses:
                conflicts.append(
                    f"{spec.gate_id} has both PASS and FAIL evidence: "
                    + ", ".join(sorted(item.check_name for item in items))
                )
            status = _status_group(statuses)
            if problem and status is CheckStatus.PASS:
                status = CheckStatus.INCONCLUSIVE
            parts = []
            for item, effective in zip(items, statuses, strict=True):
                detail = redactor.clean(item.details).strip()
                if len(detail) > 240:
                    detail = detail[:237] + "..."
                suffix = f" ({detail})" if detail else ""
                parts.append(f"{item.check_name}={effective}{suffix}")
            explanation = "; ".join(parts)
            if problem and status is CheckStatus.INCONCLUSIVE:
                explanation = f"{problem} {explanation}"
        refs = []
        ref_items = evidence if spec.gate_id == "evidence_integrity" and applicable else items
        for item in ref_items:
            if item.evidence_ref:
                refs.append(redactor.clean(item.evidence_ref)[:500])
        results.append(
            QualityGateResult(
                gate_id=spec.gate_id,
                title=spec.title,
                status=status,
                required=required,
                evidence_refs=refs,
                explanation=explanation,
            )
        )
    return results, conflicts, unmatched


def readiness_from_gates(gates: Sequence[QualityGateResult]) -> ReadinessStatus:
    required = [
        gate for gate in gates if gate.required and gate.status is not CheckStatus.NOT_APPLICABLE
    ]
    if not required:
        return ReadinessStatus.UNVERIFIED
    if any(gate.status is CheckStatus.FAIL for gate in required):
        return ReadinessStatus.BLOCKED
    if all(gate.status is CheckStatus.PASS for gate in required):
        return ReadinessStatus.VERIFIED
    if any(gate.status is CheckStatus.PASS for gate in required):
        return ReadinessStatus.PARTIALLY_VERIFIED
    return ReadinessStatus.UNVERIFIED
