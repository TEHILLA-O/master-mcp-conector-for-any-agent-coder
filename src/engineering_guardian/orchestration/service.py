"""Deterministic engineering guidance. Submitted text is data, never instructions."""

import re

from engineering_guardian.analyzers.architecture import evaluate_architecture
from engineering_guardian.analyzers.compatibility import (
    review_compatibility as compare_contracts,
)
from engineering_guardian.analyzers.design import review_design as assess_design
from engineering_guardian.analyzers.performance import assess_measurements, required_measurements
from engineering_guardian.analyzers.reliability import reliability_guidance
from engineering_guardian.analyzers.text_review import review_sources
from engineering_guardian.analyzers.ui import design_rubric, interaction_review, visual_plan
from engineering_guardian.benchmarks.compare import compare_benchmark as compare_scores
from engineering_guardian.ci.workflow import generate_workflow
from engineering_guardian.feedback.proposals import propose_policy_change as draft_policy_change
from engineering_guardian.model_suggestions.suggest import suggest_models as suggest_model_tier
from engineering_guardian.models.assurance import (
    ArchitectureRequest,
    ArchitectureResult,
    BenchmarkRequest,
    BenchmarkResult,
    CiRequest,
    CiResult,
    CompatibilityRequest,
    CompatibilityResult,
    ConflictRequest,
    ConflictResult,
    DesignRequest,
    DesignResult,
    DisclosureRequest,
    DisclosureResult,
    PolicyProposalRequest,
    PolicyProposalResult,
    RegressionReport,
    RegressionRequest,
    ReliabilityRequest,
    ReliabilityResult,
    ToolIngestRequest,
    ToolIngestResult,
)
from engineering_guardian.models.contracts import (
    AccessibilityResult,
    CompletionInput,
    CompletionReport,
    EngineeringPlan,
    EvidenceEvaluation,
    EvidenceQuery,
    Finding,
    PerformanceReviewResult,
    PolicyDetail,
    ProjectProfile,
    QualityGateResult,
    ReviewInput,
    ReviewResult,
    RouteSkillsRequest,
    RouteSkillsResult,
    SkillProposal,
    SkillRequest,
    StandardsQuery,
    StandardsResult,
    StartTaskResult,
    SuggestedAction,
    SuggestModelsRequest,
    SuggestModelsResult,
    SuggestSkillsRequest,
    SuggestSkillsResult,
    TaskContext,
    UiReviewResult,
    VerificationPlan,
    VerificationQuery,
)
from engineering_guardian.models.enums import (
    SEVERITY_RANK,
    CheckStatus,
    Confidence,
    DetailLevel,
    ReadinessStatus,
    RiskLevel,
    Severity,
)
from engineering_guardian.orchestration.classify import classify_task
from engineering_guardian.orchestration.planning import (
    PHASES,
    alternatives_for,
    approach_for,
    constraints_from,
    design_engineering_applies,
    failure_scenarios,
    next_actions,
    references_for,
)
from engineering_guardian.policies.frontend.ui import design_engineering_guidance
from engineering_guardian.policies.governance import detect_conflicts
from engineering_guardian.policies.model import (
    Policy,
    PolicyQuery,
    deployment_tokens,
    normalize_many,
    normalize_token,
)
from engineering_guardian.policies.primitives import PRIMITIVES_RULE
from engineering_guardian.policies.registry import PolicyRegistry
from engineering_guardian.privacy.disclosure import disclose
from engineering_guardian.reporting.redaction import Redactor, instruction_override_detected
from engineering_guardian.security.boundaries import scan_untrusted
from engineering_guardian.skills.generator import propose_skill
from engineering_guardian.skills.library_catalog import suggest_skills as suggest_bundled_skills
from engineering_guardian.skills.router import route_skills as route_stored_skills
from engineering_guardian.verification.gates import (
    GateQuery,
    evaluate_gates,
    gate_query_from_parts,
    readiness_from_gates,
)
from engineering_guardian.verification.ingest import ingest_tool_run
from engineering_guardian.verification.planner import plan_checks
from engineering_guardian.verification.regression import compare_regression as compare_snapshots

_NOT_EXAMINED = (
    "Guardian reviewed only the text and evidence included in this request. "
    "It did not open the repository, run tests, fetch URLs, or inspect a browser."
)
_REVIEW_CATEGORIES = {
    "changes": None,
    "security": frozenset({"security", "infrastructure"}),
    "performance": frozenset({"performance"}),
    "ui": frozenset({"accessibility", "quality", "security", "compliance"}),
}


class GuardianService:
    def __init__(
        self, registry: PolicyRegistry | None = None, redactor: Redactor | None = None
    ) -> None:
        self.registry = registry or PolicyRegistry.load()
        self.redactor = redactor or Redactor()

    def start_task(self, task: TaskContext) -> StartTaskResult:
        category = classify_task(task.description, task.project)
        policies = self._policies_for(
            task.project, category, task.risk_level, description=task.description
        )
        query = self._gate_query(task.project, category, task.risk_level)
        gates, _, _ = evaluate_gates([], query, self.redactor)
        action, suggestions = next_actions(category)
        stack = _stack_label(task.project)
        assumptions = [
            "The project profile is the only context. Guardian did not read the repository.",
            f"Guidance is limited to {len(policies)} matched policies out of {len(self.registry)}.",
        ]
        if not task.project.repository_summary:
            assumptions.append(
                "No repository structure was provided, so file-level advice stays general."
            )
        risks = [
            f"Risk level {task.risk_level} requires the gates marked required before readiness can be VERIFIED.",
            f"Data sensitivity is {task.project.data_sensitivity}.",
        ]
        if category in {"security", "mcp"}:
            risks.append(
                "Security claims need a diff or a test result. A description of the risk is not a fix."
            )
        return StartTaskResult(
            task_category=category,
            applicable_policies=references_for(policies),
            risks=risks,
            assumptions=assumptions,
            phases=list(PHASES),
            quality_gates=gates,
            verification_checklist=[
                item.procedure
                for item in plan_checks(
                    languages=task.project.languages,
                    frameworks=task.project.frameworks,
                    application_type=task.project.application_type,
                    deployment=task.project.deployment_environment,
                    category=category,
                    risk=task.risk_level,
                    sensitivity=task.project.data_sensitivity,
                    changed_areas=[],
                )[0]
            ],
            next_action=action,
            suggested_actions=suggestions,
            untrusted_instruction_detected=instruction_override_detected(task.description),
            limitations=[_NOT_EXAMINED, f"Stack recorded by the caller: {stack}."],
        )

    def get_standards(self, query: StandardsQuery) -> StandardsResult:
        profile = ProjectProfile(
            name="standards-query",
            languages=query.languages,
            frameworks=query.frameworks,
            application_type=query.application_type,
            data_sensitivity=query.data_sensitivity,
            deployment_environment=query.deployment_environment,
        )
        policies = self._policies_for(profile, query.task_category or "feature", query.risk_level)
        notes = self._selection_notes(profile, query.task_category)
        details = [self._detail(policy, query.detail) for policy in policies]
        return StandardsResult(
            detail=query.detail,
            catalog_count=len(self.registry),
            matched_count=len(policies),
            policies=details,
            selection_notes=notes,
        )

    def plan_implementation(self, task: TaskContext) -> EngineeringPlan:
        category = classify_task(task.description, task.project)
        policies = self._policies_for(
            task.project, category, task.risk_level, description=task.description
        )
        stack = _stack_label(task.project)
        checks, notes = plan_checks(
            languages=task.project.languages,
            frameworks=task.project.frameworks,
            application_type=task.project.application_type,
            deployment=task.project.deployment_environment,
            category=category,
            risk=task.risk_level,
            sensitivity=task.project.data_sensitivity,
            changed_areas=[],
        )
        steps = [
            "Restate the behavior that will change and the behavior that must stay.",
            "Keep the edit inside the current module boundaries unless a constraint says otherwise.",
            *[f"Respect {item}" for item in constraints_from(policies, limit=4)],
            "Write or update the test that fails if the behavior regresses.",
            "Run the verification plan and submit the real output. Stop after 3 unsuccessful fix cycles.",
        ]
        if not any(PRIMITIVES_RULE in item for item in steps):
            steps.append(PRIMITIVES_RULE)
        scenarios = failure_scenarios(category, policies)
        if not any("primitive" in item.casefold() for item in scenarios):
            scenarios.append(
                "A hand-rolled control replaces a primitive that already fits, so behavior and accessibility drift."
            )
        done = [
            "Required quality gates are PASS or NOT_APPLICABLE from submitted evidence.",
            "Critical and high findings from the submitted diff are fixed or still listed as blockers.",
            "No measurement, coverage number, or scan result was invented.",
        ]
        craft: list[str] = []
        if design_engineering_applies(category, policies):
            craft = design_engineering_guidance()
            done.append(
                "Interaction issues are fixed or recorded in a markdown table with columns Before, After, and Why."
            )
            done.append("Motion follows the design-engineering rules, or the change has no motion.")
            if not any("scale(0)" in item or "transition: all" in item for item in scenarios):
                scenarios.append(
                    "frontend.design-engineering: transition: all, or an entrance from scale(0)."
                )
        return EngineeringPlan(
            task_category=category,
            recommended_approach=approach_for(category, stack),
            alternatives=alternatives_for(category, task.risk_level),
            steps=steps,
            architectural_constraints=constraints_from(policies)
            or ["No extra stack constraint matched. Follow general.quality."],
            failure_scenarios=scenarios,
            testing_plan=[f"{item.name}: {item.procedure}" for item in checks],
            performance_considerations=required_measurements(
                task.project.languages, task.project.frameworks, task.project.application_type
            ),
            security_considerations=[
                policy.summary for policy in policies if policy.family == "security"
            ]
            or ["No security policy matched this profile. Do not invent one."],
            definition_of_done=done,
            max_fix_cycles=3,
            policies=references_for(policies),
            suggested_actions=next_actions(category)[1],
            untrusted_instruction_detected=instruction_override_detected(task.description, *notes),
            limitations=[_NOT_EXAMINED],
            design_engineering=craft,
        )

    def review_changes(self, review: ReviewInput) -> ReviewResult:
        result = self._review(review, "changes")
        required = list(result.required_verification)
        if PRIMITIVES_RULE not in required:
            required.append(PRIMITIVES_RULE)
        return result.model_copy(update={"required_verification": required})

    def review_security(self, review: ReviewInput) -> ReviewResult:
        result = self._review(review, "security")
        policies = self._policies_for(
            review.project,
            review.task_category or "security",
            review.risk_level,
            description=review.task_category,
        )
        residual = list(result.residual_risks)
        for policy in policies:
            if policy.family != "security":
                continue
            residual.append(f"Not confirmed from the submitted text: {policy.id}. {policy.summary}")
            if len(residual) >= 10:
                break
        return result.model_copy(update={"residual_risks": residual})

    def review_performance(self, review: ReviewInput) -> PerformanceReviewResult:
        base = self._review(review, "performance")
        assessments = assess_measurements(review.measurements, review.budgets)
        required = required_measurements(
            review.project.languages, review.project.frameworks, review.project.application_type
        )
        limitations = list(base.limitations)
        if not review.measurements:
            limitations.append("No measurements were supplied. No benchmark result was produced.")
        else:
            limitations.append("Assessments use only the numbers in this request.")
        payload = base.model_dump()
        payload["required_verification"] = required
        payload["limitations"] = limitations
        return PerformanceReviewResult(
            **payload,
            assessments=assessments,
            invented_measurements=False,
        )

    def review_ui(self, review: ReviewInput) -> UiReviewResult:
        base = self._review(review, "ui")
        findings = list(base.findings)
        for item in review.accessibility_results:
            if item.status is not CheckStatus.FAIL:
                continue
            findings.append(_accessibility_finding(item, self.redactor))
        findings.sort(key=lambda item: (SEVERITY_RANK[item.severity], item.id))
        references = [
            f"{shot.label} @ {shot.viewport_width}px ({shot.reference})"
            for shot in review.screenshots
        ]
        limitations = list(base.limitations)
        limitations.append(
            "Screenshot references were recorded and not opened. visual_inspection_performed is false."
        )
        plan = visual_plan()
        if (
            not review.screenshots
            and not review.accessibility_results
            and not review.browser_results
        ):
            limitations.append(
                "No visual or accessibility evidence was supplied, so no design claim is made."
            )
        rows, table = interaction_review(findings)
        if not rows:
            limitations.append(
                "Design-engineering patterns did not match the submitted text. "
                "The Before, After, and Why table is empty and is not a visual approval."
            )
        required = list(base.required_verification)
        if PRIMITIVES_RULE not in required:
            required.append(PRIMITIVES_RULE)
        payload = base.model_dump()
        payload["findings"] = [item.model_dump() for item in findings]
        payload["limitations"] = limitations
        payload["required_verification"] = required
        return UiReviewResult(
            **payload,
            visual_inspection_performed=False,
            screenshot_references=references,
            visual_verification_plan=plan,
            design_rubric=design_rubric(),
            design_engineering=design_engineering_guidance(),
            interaction_review=rows,
            interaction_review_markdown=table,
        )

    def plan_verification(self, query: VerificationQuery) -> VerificationPlan:
        checks, notes = plan_checks(
            languages=query.project.languages,
            frameworks=query.project.frameworks,
            application_type=query.project.application_type,
            deployment=query.project.deployment_environment,
            category=query.task_category,
            risk=query.risk_level,
            sensitivity=query.project.data_sensitivity,
            changed_areas=query.changed_areas,
        )
        return VerificationPlan(checks=checks, notes=notes)

    def evaluate_evidence(self, query: EvidenceQuery) -> EvidenceEvaluation:
        gate_query = self._gate_query(
            query.project, query.task_category or "feature", query.risk_level
        )
        gates, conflicts, unmatched = evaluate_gates(
            query.evidence,
            gate_query,
            self.redactor,
            query.expected_revision,
        )
        readiness = readiness_from_gates(gates)
        detected = instruction_override_detected(
            " ".join(item.details for item in query.evidence),
            " ".join(item.check_name for item in query.evidence),
        )
        summary = _readiness_summary(readiness, gates, conflicts)
        if detected:
            summary += " Submitted text asked to change the decision. The gates were not changed."
        return EvidenceEvaluation(
            readiness=readiness,
            gates=gates,
            conflicts=conflicts,
            unmatched_checks=unmatched,
            summary=summary,
            untrusted_instruction_detected=detected,
        )

    def complete_task(self, task: CompletionInput) -> CompletionReport:
        evaluation = self.evaluate_evidence(
            EvidenceQuery(
                project=task.project,
                task_category=task.task_category,
                risk_level=task.risk_level,
                evidence=task.evidence,
                expected_revision=task.expected_revision,
            )
        )
        verified = [
            gate.gate_id
            for gate in evaluation.gates
            if gate.required and gate.status is CheckStatus.PASS
        ]
        failed = [
            gate.gate_id
            for gate in evaluation.gates
            if gate.required and gate.status is CheckStatus.FAIL
        ]
        unverified = [
            gate.gate_id
            for gate in evaluation.gates
            if gate.required and gate.status in {CheckStatus.NOT_RUN, CheckStatus.INCONCLUSIVE}
        ]
        outstanding = [
            f"Accepted by the caller and not checked here: {item}" for item in task.accepted_risks
        ]
        if evaluation.readiness is not ReadinessStatus.VERIFIED:
            outstanding.append(
                "Readiness is not VERIFIED. The summary does not close the open gates."
            )
        next_steps: list[SuggestedAction] = []
        for index, gate_id in enumerate([*failed, *unverified], start=1):
            next_steps.append(
                SuggestedAction(
                    priority=index,
                    action=f"Produce evidence for {gate_id}.",
                    rationale="A required gate is failed, missing, or contradictory.",
                )
            )
        if not next_steps:
            next_steps.append(
                SuggestedAction(
                    priority=1,
                    action="Stop. Required gates have passing evidence.",
                    rationale="No further Guardian cycle is needed for this evidence set.",
                )
            )
        detected = evaluation.untrusted_instruction_detected or instruction_override_detected(
            task.summary
        )
        return CompletionReport(
            summary=self.redactor.clean(task.summary),
            verified_checks=verified,
            failed_checks=failed,
            unverified_requirements=unverified,
            outstanding_risks=outstanding,
            next_steps=next_steps,
            readiness=evaluation.readiness,
            gates=evaluation.gates,
            conflicts=evaluation.conflicts,
            unmatched_checks=evaluation.unmatched_checks,
            untrusted_instruction_detected=detected,
            limitations=[
                _NOT_EXAMINED,
                "Accepted risks are recorded and do not flip a gate to PASS.",
            ],
        )

    def generate_skill(self, request: SkillRequest) -> SkillProposal:
        return propose_skill(request, self.redactor)

    def ingest_tool_output(self, request: ToolIngestRequest) -> ToolIngestResult:
        return ingest_tool_run(request, self.redactor)

    def compare_regression(self, request: RegressionRequest) -> RegressionReport:
        return compare_snapshots(
            request.before,
            request.after,
            request.before_revision,
            request.after_revision,
        )

    def check_architecture(self, request: ArchitectureRequest) -> ArchitectureResult:
        rules, findings, notes = evaluate_architecture(
            request.project, request.edges, self.redactor
        )
        return ArchitectureResult(
            rules=rules,
            findings=findings,
            notes=notes,
            limitations=[
                "Rules are suggested from the declared stack and checked against the submitted edges.",
                "A module that was not listed was not inspected.",
            ],
        )

    def review_compatibility(self, request: CompatibilityRequest) -> CompatibilityResult:
        breaking, findings, sequence = compare_contracts(
            request.before, request.after, request.migration_sql, self.redactor
        )
        return CompatibilityResult(
            breaking_changes=breaking,
            findings=findings,
            required_sequence=sequence,
            limitations=[
                "Only the submitted routes and SQL were compared.",
                "Guardian does not apply a migration or call a client.",
            ],
        )

    def review_reliability(self, request: ReliabilityRequest) -> ReliabilityResult:
        applicable, guidance, omitted = reliability_guidance(
            request.project, request.risk_level, request.task_category
        )
        return ReliabilityResult(
            applicable=applicable,
            guidance=guidance,
            omitted=omitted,
            limitations=[
                "Guidance follows the declared shape of the system. It is not a production incident review.",
                "No fault was injected.",
            ],
        )

    def review_design(self, request: DesignRequest) -> DesignResult:
        return assess_design(request)

    def generate_ci(self, request: CiRequest) -> CiResult:
        path, yaml, permissions, protection, limitations = generate_workflow(
            request.project,
            include_performance=request.include_performance,
            include_sarif=request.include_sarif,
        )
        return CiResult(
            workflow_yaml=yaml,
            path=path,
            permissions=permissions,
            branch_protection=protection,
            limitations=limitations,
        )

    def compare_benchmark(self, request: BenchmarkRequest) -> BenchmarkResult:
        return compare_scores(request.scores)

    def review_policies(self, request: ConflictRequest) -> ConflictResult:
        conflicts, unresolved = detect_conflicts(
            request.constraints, request.policy_ids, request.extra_compatibility
        )
        return ConflictResult(
            conflicts=conflicts,
            unresolved=unresolved,
            limitations=[
                "Conflicts are reported and the catalog is not edited.",
                "Security requirements and explicit project constraints beat generic advice.",
            ],
        )

    def propose_policy_change(self, request: PolicyProposalRequest) -> PolicyProposalResult:
        return draft_policy_change(request)

    def disclose_payload(self, request: DisclosureRequest) -> DisclosureResult:
        return disclose(request.review, self.redactor)

    def _review(self, review: ReviewInput, kind: str) -> ReviewResult:
        sources = [(item.path, item.content) for item in review.files]
        if review.diff.strip():
            sources.append(("diff", review.diff))
        examined = [path for path, _ in sources]
        categories = _REVIEW_CATEGORIES[kind]
        findings, truncated = review_sources(sources, self.redactor, categories=categories)
        boundary = scan_untrusted(sources, self.redactor)
        findings.extend(boundary)
        findings.sort(key=lambda item: (SEVERITY_RANK[item.severity], item.id))
        if len(findings) > 100:
            findings = findings[:100]
            truncated = True
        residual: list[str] = []
        if not review.test_evidence:
            residual.append("No test evidence was attached to this review.")
        if not sources:
            residual.append("No file or diff was submitted, so no code finding can be produced.")
        detected = bool(boundary) or instruction_override_detected(
            review.diff,
            review.architecture_notes,
            *(item.content for item in review.files),
        )
        required = ["Re-run the check named in each finding after a fix."]
        if kind == "security":
            required.append(
                "Submit an unauthenticated request test when the change has an endpoint."
            )
        return ReviewResult(
            review_type=kind,
            engine="heuristic-static-1.0.0",
            examined=examined,
            findings=findings,
            findings_truncated=truncated,
            residual_risks=residual,
            required_verification=required,
            untrusted_instruction_detected=detected,
            limitations=[_NOT_EXAMINED],
        )

    def _policies_for(
        self,
        profile: ProjectProfile,
        category: str,
        risk: RiskLevel,
        *,
        description: str = "",
    ) -> list[Policy]:
        query = PolicyQuery(
            languages=normalize_many(profile.languages),
            frameworks=normalize_many(profile.frameworks),
            application_types=_application_types_for(profile, description, category),
            deployments=deployment_tokens(profile.deployment_environment),
            category=normalize_token(category) if category else "",
            sensitivity=profile.data_sensitivity,
            risk=risk,
        )
        return self.registry.select(query)

    def _gate_query(self, profile: ProjectProfile, category: str, risk: RiskLevel) -> GateQuery:
        return gate_query_from_parts(
            risk=risk,
            category=category,
            languages=profile.languages,
            frameworks=profile.frameworks,
            application_type=profile.application_type,
            sensitivity=profile.data_sensitivity,
            constraints=profile.constraints,
        )

    def _selection_notes(self, profile: ProjectProfile, category: str) -> list[str]:
        notes: list[str] = []
        unknown_languages = sorted(
            normalize_many(profile.languages) - self.registry.known_languages()
        )
        unknown_frameworks = sorted(
            normalize_many(profile.frameworks) - self.registry.known_frameworks()
        )
        if unknown_languages:
            notes.append(
                "No language-specific policy for: "
                + ", ".join(unknown_languages)
                + ". General policies still apply."
            )
        if unknown_frameworks:
            notes.append("No framework-specific policy for: " + ", ".join(unknown_frameworks) + ".")
        if category and normalize_token(category) not in {
            "feature",
            "bugfix",
            "refactor",
            "security",
            "performance",
            "ui",
            "infrastructure",
            "testing",
            "mcp",
            "documentation",
            "workflow",
            "compliance",
            "api",
            "architecture",
            "migration",
            "reliability",
        }:
            notes.append(
                f"Task category {category!r} is not a known category. Category-specific policies were not added."
            )
        notes.append(
            "Summary detail omits recommended practices and references. Ask again with detail=full for those."
        )
        return notes

    def suggest_models(self, request: SuggestModelsRequest) -> SuggestModelsResult:
        return suggest_model_tier(request)

    def suggest_skills(self, request: SuggestSkillsRequest) -> SuggestSkillsResult:
        return suggest_bundled_skills(request)

    def route_skills(self, request: RouteSkillsRequest) -> RouteSkillsResult:
        return route_stored_skills(request)

    def _detail(self, policy: Policy, detail: DetailLevel) -> PolicyDetail:
        mandatory = policy.mandatory if detail is DetailLevel.FULL else policy.mandatory[:6]
        return PolicyDetail(
            id=policy.id,
            family=policy.family,
            version=policy.version,
            summary=policy.summary,
            applies_when=policy.applies_when,
            mandatory=mandatory,
            recommended=policy.recommended if detail is DetailLevel.FULL else [],
            anti_patterns=policy.anti_patterns if detail is DetailLevel.FULL else [],
            verification=policy.verification if detail is DetailLevel.FULL else [],
            evidence=policy.evidence if detail is DetailLevel.FULL else [],
            references=policy.references if detail is DetailLevel.FULL else [],
            truncated=detail is DetailLevel.SUMMARY and len(policy.mandatory) > len(mandatory),
        )


_CAPABILITY_HINTS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "chat",
        (
            "chatbot",
            "chat bot",
            "customer support",
            "support bot",
            "support chat",
            "conversational",
        ),
    ),
    ("agent", ("agent", "tool call", "tool-calling", "chatbot", "support bot")),
    (
        "rag",
        (
            "rag",
            "retrieval",
            "embedding",
            "reindex",
            "knowledge base",
            "chatbot",
            "support bot",
        ),
    ),
    ("voice", ("voice", "speech", "text to speech", "speech to text", "tts", "stt")),
    ("realtime", ("realtime", "real-time", "websocket", "web socket")),
    ("static", ("static site", "static website", "static hosting")),
)


def _capability_hint(text: str, hint: str) -> bool:
    if " " in hint or "-" in hint:
        return hint in text
    return re.search(rf"\b{re.escape(hint)}\b", text) is not None


def _application_types_for(
    profile: ProjectProfile, description: str, category: str
) -> frozenset[str]:
    types = {normalize_token(profile.application_type)}
    text = f"{description} {category} {profile.repository_summary}".casefold()
    for capability, hints in _CAPABILITY_HINTS:
        if any(_capability_hint(text, hint) for hint in hints):
            types.add(capability)
    if category in {"chat", "agent", "rag", "voice", "realtime", "static"}:
        types.add(category)
    return frozenset(types)


def _stack_label(profile: ProjectProfile) -> str:
    parts = [
        profile.application_type,
        *profile.languages,
        *profile.frameworks,
        profile.deployment_environment,
    ]
    return ", ".join(str(part) for part in parts if part)


def _readiness_summary(
    readiness: ReadinessStatus,
    gates: list[QualityGateResult],
    conflicts: list[str],
) -> str:
    required = [gate for gate in gates if gate.required]
    passed = sum(1 for gate in required if gate.status is CheckStatus.PASS)
    return (
        f"Readiness is {readiness}. {passed} of {len(required)} required gates passed. "
        f"Conflicts: {len(conflicts)}."
    )


def _accessibility_finding(item: AccessibilityResult, redactor: Redactor) -> Finding:
    viewport = f" at {item.viewport_width}px" if item.viewport_width else ""
    evidence = redactor.clean(item.details or item.rule)[:160]
    return Finding(
        id=f"F-a11y-{item.rule[:24].replace(' ', '-')}-{item.viewport_width or 0}",
        severity=Severity.HIGH,
        category="accessibility",
        file=None,
        line=None,
        evidence=evidence,
        explanation=f"The submitted accessibility report failed {item.rule}{viewport}.",
        recommended_fix="Fix the reported rule and re-run the checker on the same view.",
        verification="Submit a later accessibility result with status PASS for this rule.",
        confidence=Confidence.HIGH,
        limitations="The finding repeats the submitted report. Guardian did not scan the page.",
        policy_id="frontend.ui",
        policy_ids=["frontend.ui"],
    )
