"""Versioned request and response contracts."""

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from engineering_guardian import __version__
from engineering_guardian.models.enums import (
    ApplicationType,
    CheckStatus,
    Confidence,
    CostTier,
    DataSensitivity,
    DetailLevel,
    EvidenceTrust,
    FindingOrigin,
    LatencyPreference,
    ReadinessStatus,
    RiskLevel,
    Severity,
)
from engineering_guardian.policies.version import POLICY_VERSION

CONTRACT_VERSION = "1.0"

_TEXT = 8_000
_CODE = 200_000


class APIModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ProjectProfile(APIModel):
    """Caller-supplied picture of the repository. Guardian does not discover it."""

    name: str = Field(min_length=1, max_length=200)
    languages: list[str] = Field(default_factory=list, max_length=20)
    frameworks: list[str] = Field(default_factory=list, max_length=20)
    application_type: ApplicationType = ApplicationType.SERVICE
    data_sensitivity: DataSensitivity = DataSensitivity.INTERNAL
    deployment_environment: str = Field(default="unknown", max_length=200)
    repository_summary: str = Field(default="", max_length=4_000)
    conventions: list[str] = Field(default_factory=list, max_length=30)
    constraints: list[str] = Field(default_factory=list, max_length=30)


class TaskContext(APIModel):
    description: str = Field(min_length=1, max_length=_TEXT)
    project: ProjectProfile
    risk_level: RiskLevel = RiskLevel.MEDIUM
    constraints: list[str] = Field(default_factory=list, max_length=30)
    conventions: list[str] = Field(default_factory=list, max_length=30)


class ResponseMeta(APIModel):
    contract_version: str = CONTRACT_VERSION
    policy_version: str = POLICY_VERSION
    server_version: str = __version__


class PolicyReference(APIModel):
    id: str
    family: str
    version: str
    summary: str


class PolicyDetail(PolicyReference):
    applies_when: str
    mandatory: list[str]
    recommended: list[str] = Field(default_factory=list)
    anti_patterns: list[str] = Field(default_factory=list)
    verification: list[str] = Field(default_factory=list)
    evidence: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    truncated: bool = False


class SuggestedAction(APIModel):
    priority: int = Field(ge=1, le=10)
    action: str
    rationale: str


class Phase(APIModel):
    name: str
    objective: str
    exit_criteria: str


class QualityGateResult(APIModel):
    gate_id: str
    title: str
    status: CheckStatus
    required: bool
    evidence_refs: list[str] = Field(default_factory=list)
    explanation: str


class Finding(APIModel):
    id: str
    severity: Severity
    category: str
    file: str | None = None
    line: int | None = None
    evidence: str
    explanation: str
    recommended_fix: str
    verification: str
    confidence: Confidence
    limitations: str
    origin: FindingOrigin = FindingOrigin.DETERMINISTIC
    policy_id: str = ""
    policy_ids: list[str] = Field(default_factory=list)


class Alternative(APIModel):
    name: str
    tradeoffs: str


class VerificationEvidence(APIModel):
    """One check record. Empty protocol fields stay empty; they are not invented later."""

    check_name: str = Field(min_length=1, max_length=120)
    status: CheckStatus
    timestamp: datetime | None = None
    environment: str = Field(default="", max_length=200)
    evidence_ref: str = Field(default="", max_length=500)
    details: str = Field(default="", max_length=4_000)
    check_id: str = Field(default="", max_length=120)
    tool_name: str = Field(default="", max_length=80)
    tool_version: str = Field(default="", max_length=80)
    revision: str = Field(default="", max_length=80)
    file_hashes: list[str] = Field(default_factory=list, max_length=40)
    exit_code: int | None = None
    evidence_digest: str = Field(default="", max_length=128)
    policy_version: str = Field(default="", max_length=40)
    limitations: str = Field(default="", max_length=1_000)
    attestation: str = Field(default="", max_length=200)
    trust: EvidenceTrust | None = None


class CodeSubmission(APIModel):
    path: str = Field(min_length=1, max_length=400)
    content: str = Field(max_length=_CODE)


class Measurement(APIModel):
    name: str = Field(min_length=1, max_length=80)
    value: float
    unit: str = Field(min_length=1, max_length=40)
    baseline: float | None = None
    environment: str = Field(default="", max_length=200)
    timestamp: datetime | None = None
    source: str = Field(default="", max_length=200)


class PerformanceBudget(APIModel):
    name: str = Field(min_length=1, max_length=80)
    max_value: float
    unit: str = Field(min_length=1, max_length=40)


class ScreenshotReference(APIModel):
    """A pointer to a screenshot the coding agent captured. Guardian does not open it."""

    label: str = Field(min_length=1, max_length=120)
    viewport_width: int = Field(ge=1, le=10_000)
    reference: str = Field(min_length=1, max_length=500)
    notes: str = Field(default="", max_length=1_000)


class AccessibilityResult(APIModel):
    rule: str = Field(min_length=1, max_length=160)
    status: CheckStatus
    details: str = Field(default="", max_length=2_000)
    viewport_width: int | None = Field(default=None, ge=1, le=10_000)


class ReviewInput(APIModel):
    files: list[CodeSubmission] = Field(default_factory=list, max_length=40)
    diff: str = Field(default="", max_length=_CODE)
    project: ProjectProfile
    test_evidence: list[VerificationEvidence] = Field(default_factory=list, max_length=80)
    architecture_notes: str = Field(default="", max_length=_TEXT)
    measurements: list[Measurement] = Field(default_factory=list, max_length=40)
    budgets: list[PerformanceBudget] = Field(default_factory=list, max_length=40)
    screenshots: list[ScreenshotReference] = Field(default_factory=list, max_length=20)
    accessibility_results: list[AccessibilityResult] = Field(default_factory=list, max_length=80)
    browser_results: list[VerificationEvidence] = Field(default_factory=list, max_length=40)
    risk_level: RiskLevel = RiskLevel.MEDIUM
    task_category: str = Field(default="", max_length=40)


class StandardsQuery(APIModel):
    languages: list[str] = Field(default_factory=list, max_length=20)
    frameworks: list[str] = Field(default_factory=list, max_length=20)
    application_type: ApplicationType = ApplicationType.SERVICE
    data_sensitivity: DataSensitivity = DataSensitivity.INTERNAL
    deployment_environment: str = Field(default="unknown", max_length=200)
    task_category: str = Field(default="", max_length=40)
    risk_level: RiskLevel = RiskLevel.MEDIUM
    detail: DetailLevel = DetailLevel.SUMMARY


class VerificationQuery(APIModel):
    project: ProjectProfile
    task_category: str = Field(default="feature", max_length=40)
    risk_level: RiskLevel = RiskLevel.MEDIUM
    changed_areas: list[str] = Field(default_factory=list, max_length=40)


class EvidenceQuery(APIModel):
    project: ProjectProfile
    task_category: str = Field(default="feature", max_length=40)
    risk_level: RiskLevel = RiskLevel.MEDIUM
    evidence: list[VerificationEvidence] = Field(default_factory=list, max_length=100)
    expected_revision: str = Field(default="", max_length=80)


class CompletionInput(APIModel):
    summary: str = Field(min_length=1, max_length=_TEXT)
    project: ProjectProfile
    task_category: str = Field(default="feature", max_length=40)
    risk_level: RiskLevel = RiskLevel.MEDIUM
    evidence: list[VerificationEvidence] = Field(default_factory=list, max_length=100)
    accepted_risks: list[str] = Field(default_factory=list, max_length=20)
    expected_revision: str = Field(default="", max_length=80)


class SkillRequest(APIModel):
    name: str = Field(min_length=1, max_length=80)
    purpose: str = Field(min_length=1, max_length=_TEXT)
    activation: str = Field(min_length=1, max_length=1_024)
    instructions: list[str] = Field(min_length=1, max_length=40)
    required_context: list[str] = Field(default_factory=list, max_length=20)
    verification: list[str] = Field(min_length=1, max_length=20)
    host: str = Field(default="cursor", max_length=40)
    include_script: bool = False
    repeat_count: int = Field(default=1, ge=0, le=10_000)
    stable_workflow: bool = False
    force: bool = False


class StartTaskResult(ResponseMeta):
    task_category: str
    applicable_policies: list[PolicyReference]
    risks: list[str]
    assumptions: list[str]
    phases: list[Phase]
    quality_gates: list[QualityGateResult]
    verification_checklist: list[str]
    next_action: str
    suggested_actions: list[SuggestedAction]
    untrusted_instruction_detected: bool
    limitations: list[str]


class StandardsResult(ResponseMeta):
    detail: DetailLevel
    catalog_count: int
    matched_count: int
    policies: list[PolicyDetail]
    selection_notes: list[str]


class EngineeringPlan(ResponseMeta):
    task_category: str
    recommended_approach: str
    alternatives: list[Alternative]
    steps: list[str]
    architectural_constraints: list[str]
    failure_scenarios: list[str]
    testing_plan: list[str]
    performance_considerations: list[str]
    security_considerations: list[str]
    definition_of_done: list[str]
    max_fix_cycles: int
    policies: list[PolicyReference]
    suggested_actions: list[SuggestedAction]
    untrusted_instruction_detected: bool
    limitations: list[str]
    # Populated for UI and frontend implementation plans. Empty for other tasks.
    design_engineering: list[str] = Field(default_factory=list)


class ReviewResult(ResponseMeta):
    review_type: str
    engine: str
    examined: list[str]
    findings: list[Finding]
    findings_truncated: bool
    residual_risks: list[str]
    required_verification: list[str]
    untrusted_instruction_detected: bool
    limitations: list[str]


class MetricAssessment(APIModel):
    name: str
    status: CheckStatus
    supplied_value: float | None = None
    unit: str | None = None
    baseline: float | None = None
    target: str | None = None
    target_source: str | None = None
    explanation: str


class PerformanceReviewResult(ReviewResult):
    assessments: list[MetricAssessment]
    invented_measurements: bool


class InteractionReviewRow(APIModel):
    """One cell row of the Before / After / Why interaction table."""

    before: str
    after: str
    why: str


class UiReviewResult(ReviewResult):
    visual_inspection_performed: bool
    screenshot_references: list[str]
    visual_verification_plan: list[str]
    design_rubric: list[str]
    design_engineering: list[str] = Field(default_factory=list)
    interaction_review: list[InteractionReviewRow] = Field(default_factory=list)
    interaction_review_markdown: str = ""


class PlannedCheck(APIModel):
    name: str
    purpose: str
    procedure: str
    evidence_required: str
    gate_id: str


class VerificationPlan(ResponseMeta):
    checks: list[PlannedCheck]
    notes: list[str]


class EvidenceEvaluation(ResponseMeta):
    readiness: ReadinessStatus
    gates: list[QualityGateResult]
    conflicts: list[str]
    unmatched_checks: list[str]
    summary: str
    untrusted_instruction_detected: bool


class CompletionReport(ResponseMeta):
    summary: str
    verified_checks: list[str]
    failed_checks: list[str]
    unverified_requirements: list[str]
    outstanding_risks: list[str]
    next_steps: list[SuggestedAction]
    readiness: ReadinessStatus
    gates: list[QualityGateResult]
    conflicts: list[str]
    unmatched_checks: list[str]
    untrusted_instruction_detected: bool
    limitations: list[str]


class SkillFile(APIModel):
    path: str
    content: str
    media_type: str


class SkillProposal(ResponseMeta):
    create: bool
    reason: str
    name: str
    version: str
    install_path: str
    files: list[SkillFile]
    validation_errors: list[str]
    install_allowed: bool
    review_required: bool
    activation: str


class SuggestModelsRequest(APIModel):
    """Ask which models fit a task. The server does not call a provider."""

    task_description: str = Field(min_length=1, max_length=_TEXT)
    max_cost_tier: CostTier | None = None
    needs_vision: bool = False
    needs_long_context: bool = False
    latency_preference: LatencyPreference = LatencyPreference.BALANCED


class SuggestedModel(APIModel):
    provider: str
    model_id: str
    cost_tier: CostTier
    strengths: list[str]
    reason: str
    requires_authorization: bool


class ModelTierGroup(APIModel):
    tier: CostTier
    models: list[SuggestedModel]


class SuggestModelsResult(ResponseMeta):
    task_class: str
    groups: list[ModelTierGroup]
    recommended: SuggestedModel
    requires_authorization: bool
    caller_note: str
    policy: PolicyReference
    limitations: list[str]


class SuggestSkillsRequest(APIModel):
    """Ask which bundled shared skills fit a task. Guardian does not run them."""

    task_description: str = Field(min_length=1, max_length=_TEXT)
    category: str = Field(default="", max_length=100)
    skill_name: str = Field(default="", max_length=100)
    detail: DetailLevel = DetailLevel.SUMMARY


class BundledSkill(APIModel):
    name: str
    title: str
    area: str
    invoke_when: str
    related_policies: list[str]
    license: str
    source: str
    files: list[str]
    content: str | None = None


class SuggestSkillsResult(ResponseMeta):
    skills: list[BundledSkill]
    available: list[str]
    not_copied: list[str]
    limitations: list[str]


class RouteSkillsRequest(APIModel):
    """Ask which stored skills and policy groups fit a task. Guardian does not run them."""

    task: str = Field(default="", max_length=_TEXT)
    stack: str = Field(default="", max_length=400)
    file_paths: list[str] = Field(default_factory=list, max_length=40)
    stage: str = Field(default="", max_length=80)
    limit: int = Field(default=3)


class RoutedSkillLoad(APIModel):
    tool: str
    arguments: dict[str, str]
    instruction: str


class RoutedSkillMatch(APIModel):
    id: str
    name: str
    kind: str
    area: str
    score: int
    reasons: list[str]
    summary: str
    when_to_use: str
    related_policies: list[str]
    load: RoutedSkillLoad


class RouteSkillsResult(ResponseMeta):
    matches: list[RoutedSkillMatch]
    matched: bool
    limit: int
    fallback: str | None = None
    limitations: list[str]
