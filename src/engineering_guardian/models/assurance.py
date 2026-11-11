"""Request and response models for the assurance tools.

Optional fields on the original contracts stay optional. These models are the
new tool arguments.
"""

from datetime import datetime
from typing import Literal

from pydantic import Field, field_validator

from engineering_guardian.models.contracts import (
    APIModel,
    Finding,
    ProjectProfile,
    ResponseMeta,
    ReviewInput,
    ScreenshotReference,
    VerificationEvidence,
)
from engineering_guardian.models.enums import CheckStatus, RegressionClass, RiskLevel


class ToolIngestRequest(APIModel):
    check_name: str = Field(min_length=1, max_length=120)
    tool_name: str = Field(default="", max_length=80)
    tool_version: str = Field(default="", max_length=80)
    exit_code: int | None = None
    revision: str = Field(default="", max_length=80)
    environment: str = Field(default="", max_length=200)
    evidence_ref: str = Field(default="", max_length=500)
    evidence_digest: str = Field(default="", max_length=128)
    attestation: str = Field(default="", max_length=200)
    claimed_status: CheckStatus | None = None
    executed_at: datetime | None = None
    sarif_json: str = Field(default="", max_length=200_000)
    statement: str = Field(default="", max_length=2_000)
    claimed_origin: Literal["DETERMINISTIC", "AI_ASSISTED", "UNVERIFIED_SUSPICION"] | None = None


class ToolIngestResult(ResponseMeta):
    evidence: VerificationEvidence | None = None
    findings: list[Finding] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)
    rejected_reason: str = ""
    limitations: list[str]


class CheckObservation(APIModel):
    name: str = Field(min_length=1, max_length=120)
    status: CheckStatus
    revision: str = Field(default="", max_length=80)


class RegressionRequest(APIModel):
    before: list[CheckObservation] = Field(default_factory=list, max_length=100)
    after: list[CheckObservation] = Field(default_factory=list, max_length=100)
    before_revision: str = Field(min_length=1, max_length=80)
    after_revision: str = Field(min_length=1, max_length=80)


class RegressionItem(APIModel):
    name: str
    classification: RegressionClass
    explanation: str


class RegressionReport(ResponseMeta):
    items: list[RegressionItem]
    status: CheckStatus
    summary: str
    limitations: list[str]


class ImportEdgeModel(APIModel):
    importer: str = Field(min_length=1, max_length=300)
    imported: str = Field(min_length=1, max_length=300)


class ArchitectureRuleModel(APIModel):
    rule_id: str
    importer_prefix: str
    forbidden_import_prefix: str
    reason: str


class ArchitectureRequest(APIModel):
    project: ProjectProfile
    edges: list[ImportEdgeModel] = Field(default_factory=list, max_length=200)


class ArchitectureResult(ResponseMeta):
    rules: list[ArchitectureRuleModel]
    findings: list[Finding]
    notes: list[str]
    limitations: list[str]


class RouteShape(APIModel):
    method: str = Field(min_length=1, max_length=16)
    path: str = Field(min_length=1, max_length=300)
    response_fields: list[str] = Field(default_factory=list, max_length=80)


class CompatibilityRequest(APIModel):
    before: list[RouteShape] = Field(default_factory=list, max_length=100)
    after: list[RouteShape] = Field(default_factory=list, max_length=100)
    migration_sql: str = Field(default="", max_length=50_000)


class CompatibilityResult(ResponseMeta):
    breaking_changes: list[str]
    findings: list[Finding]
    required_sequence: list[str]
    limitations: list[str]


class ReliabilityRequest(APIModel):
    project: ProjectProfile
    risk_level: RiskLevel = RiskLevel.MEDIUM
    task_category: str = Field(default="", max_length=40)


class ReliabilityResult(ResponseMeta):
    applicable: bool
    guidance: list[str]
    omitted: list[str]
    limitations: list[str]


class ProductContext(APIModel):
    category: str = Field(min_length=1, max_length=120)
    audience: str = Field(min_length=1, max_length=300)
    primary_journey: str = Field(min_length=1, max_length=500)
    visual_identity: str = Field(default="", max_length=300)
    design_system: str = Field(default="", max_length=200)
    accessibility: str = Field(default="", max_length=200)
    density: str = Field(default="", max_length=80)


class DesignChecklistItem(APIModel):
    name: str = Field(min_length=1, max_length=80)
    status: CheckStatus
    evidence_ref: str = Field(default="", max_length=500)
    notes: str = Field(default="", max_length=500)


class DesignRequest(APIModel):
    product: ProductContext | None = None
    screenshots: list[ScreenshotReference] = Field(default_factory=list, max_length=20)
    browser_results: list[VerificationEvidence] = Field(default_factory=list, max_length=40)
    checklist: list[DesignChecklistItem] = Field(default_factory=list, max_length=40)


class DesignResult(ResponseMeta):
    guardian_inspected_pixels: bool
    agent_supplied_visual_evidence: bool
    missing_context: list[str]
    checklist: list[DesignChecklistItem]
    guidance: list[str]
    limitations: list[str]

    @field_validator("guardian_inspected_pixels")
    @classmethod
    def _pixels_stay_unseen(cls, _value: bool) -> bool:
        return False


class CiRequest(APIModel):
    project: ProjectProfile
    include_performance: bool = False
    include_sarif: bool = False


class CiResult(ResponseMeta):
    workflow_yaml: str
    path: str
    permissions: list[str]
    branch_protection: list[str]
    limitations: list[str]


class TaskScore(APIModel):
    task_id: str = Field(min_length=1, max_length=80)
    arm: Literal["baseline", "guardian"]
    hidden_passed: int = Field(ge=0, le=10_000)
    hidden_total: int = Field(ge=0, le=10_000)
    regressions: int = Field(ge=0, le=10_000)
    security_defects: int = Field(ge=0, le=10_000)
    human_findings: int = Field(default=0, ge=0, le=10_000)
    coverage_ratio: float | None = Field(default=None, ge=0, le=1)
    seconds: float | None = Field(default=None, ge=0)
    tokens: int | None = Field(default=None, ge=0)


class BenchmarkRequest(APIModel):
    scores: list[TaskScore] = Field(default_factory=list, max_length=200)


class BenchmarkResult(ResponseMeta):
    suite: list[str]
    executed: bool
    paired_tasks: int
    uncertainty: str
    helped: list[str]
    no_effect: list[str]
    worse: list[str]
    hidden_passed_delta: int
    policy_recommendations: list[str]
    limitations: list[str]


class ConflictRequest(APIModel):
    constraints: list[str] = Field(default_factory=list, max_length=40)
    policy_ids: list[str] = Field(default_factory=list, max_length=80)
    extra_compatibility: dict[str, str] = Field(default_factory=dict)


class PolicyConflictModel(APIModel):
    left: str
    right: str
    blocking: bool
    precedence: str
    resolution: str


class ConflictResult(ResponseMeta):
    conflicts: list[PolicyConflictModel]
    unresolved: list[str]
    limitations: list[str]


class PolicyProposalRequest(APIModel):
    policy_id: str = Field(min_length=1, max_length=80)
    proposed_change: str = Field(min_length=1, max_length=2_000)
    evidence: list[str] = Field(default_factory=list, max_length=20)


class PolicyProposalResult(ResponseMeta):
    proposal_id: str
    policy_id: str
    from_version: str
    proposed_version: str
    applied: bool
    approval_steps: list[str]
    rollback_to: str
    limitations: list[str]

    @field_validator("applied")
    @classmethod
    def _never_applied(cls, _value: bool) -> bool:
        return False


class DisclosureRequest(APIModel):
    review: ReviewInput


class DisclosureResult(ResponseMeta):
    fields: list[str]
    payload_bytes: int
    blocked_fields: list[str]
    secrets_detected: bool
    zero_retention: bool
    source_logged: bool
    local_only_recommended: bool
    code_upload_allowed: bool
    limitations: list[str]

    @field_validator("source_logged")
    @classmethod
    def _no_source_logs(cls, _value: bool) -> bool:
        return False

    @field_validator("zero_retention")
    @classmethod
    def _no_retention(cls, _value: bool) -> bool:
        return True
