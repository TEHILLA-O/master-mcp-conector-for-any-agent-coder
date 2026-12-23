"""Turn a tool result the agent already captured into a check record.

A claimed pass without an exit code or SARIF stays inconclusive.
"""

import hashlib

from engineering_guardian.analyzers.sarif import parse_sarif
from engineering_guardian.models.assurance import ToolIngestRequest, ToolIngestResult
from engineering_guardian.models.contracts import Finding, VerificationEvidence
from engineering_guardian.models.enums import CheckStatus, Confidence, FindingOrigin, Severity
from engineering_guardian.reporting.redaction import Redactor
from engineering_guardian.verification.trust import PROTOCOL_LIMIT

_LIMITATIONS = [
    "Guardian did not execute the tool.",
    PROTOCOL_LIMIT,
    "An AI statement is not promoted to a deterministic defect without tool output.",
]


def ingest_tool_run(request: ToolIngestRequest, redactor: Redactor) -> ToolIngestResult:
    notes = list(_LIMITATIONS)
    findings: list[Finding] = []
    executed: bool | None = None
    if request.sarif_json.strip():
        try:
            findings, sarif_notes, executed = parse_sarif(request.sarif_json, redactor)
        except ValueError as exc:
            return ToolIngestResult(
                evidence=None,
                findings=[],
                notes=notes,
                rejected_reason=str(exc),
                limitations=_LIMITATIONS,
            )
        notes.extend(sarif_notes)
    status, reason = _status(request, executed, bool(findings))
    if request.statement.strip() and not findings:
        findings.append(_statement(request, redactor))
    if reason:
        notes.append(reason)
    evidence = VerificationEvidence(
        check_name=request.check_name,
        status=status,
        timestamp=request.executed_at,
        environment=request.environment,
        evidence_ref=request.evidence_ref,
        details=redactor.clean(request.statement or request.tool_name)[:500],
        tool_name=request.tool_name,
        tool_version=request.tool_version,
        revision=request.revision,
        exit_code=request.exit_code,
        evidence_digest=request.evidence_digest,
        attestation=request.attestation,
        limitations=PROTOCOL_LIMIT,
    )
    return ToolIngestResult(
        evidence=evidence,
        findings=findings,
        notes=notes,
        rejected_reason=reason
        if status is CheckStatus.INCONCLUSIVE and request.claimed_status is CheckStatus.PASS
        else "",
        limitations=_LIMITATIONS,
    )


def _status(
    request: ToolIngestRequest,
    executed: bool | None,
    has_findings: bool,
) -> tuple[CheckStatus, str]:
    if executed is False:
        return CheckStatus.NOT_RUN, "The tool invocation reported that it did not succeed."
    if request.exit_code is None and not request.sarif_json.strip():
        if request.claimed_status is CheckStatus.PASS:
            return (
                CheckStatus.INCONCLUSIVE,
                "A pass was claimed without an exit code or tool output.",
            )
        return request.claimed_status or CheckStatus.NOT_RUN, ""
    if request.exit_code == 0:
        derived = CheckStatus.PASS
    elif request.exit_code is not None or has_findings:
        derived = CheckStatus.FAIL
    else:
        return (
            CheckStatus.INCONCLUSIVE,
            "SARIF contained no results and no exit code, so it is not a pass.",
        )
    if request.claimed_status is not None and request.claimed_status is not derived:
        return (
            CheckStatus.INCONCLUSIVE,
            f"Claimed status {request.claimed_status} contradicts the tool result {derived}.",
        )
    return derived, ""


def _statement(request: ToolIngestRequest, redactor: Redactor) -> Finding:
    origin = FindingOrigin.UNVERIFIED_SUSPICION
    if request.claimed_origin == "AI_ASSISTED":
        origin = FindingOrigin.AI_ASSISTED
    excerpt = redactor.clean(request.statement.strip())
    if len(excerpt) > 160:
        excerpt = excerpt[:157] + "..."
    digest = hashlib.sha256(excerpt.encode()).hexdigest()[:10]
    return Finding(
        id=f"F-assessment-{digest}",
        severity=Severity.INFO,
        category="assessment",
        file=None,
        line=None,
        evidence=excerpt,
        explanation=(
            "This statement is not an established defect. No tool output supports it."
            if origin is not FindingOrigin.DETERMINISTIC
            else "This statement was not accepted as a tool finding."
        ),
        recommended_fix="Attach SARIF or an exit code before treating the statement as a defect.",
        verification="Re-run the relevant tool and submit its output.",
        confidence=Confidence.LOW,
        limitations="Reasoning without tool output stays AI-assisted or unverified.",
        origin=origin,
        policy_id="general.testing",
        policy_ids=["general.testing"],
    )
