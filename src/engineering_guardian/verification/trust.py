"""Classify submitted check records. Labels from the caller are not upgrades."""

import re
from collections.abc import Sequence

from engineering_guardian.models.contracts import VerificationEvidence
from engineering_guardian.models.enums import RISK_RANK, CheckStatus, EvidenceTrust, RiskLevel

_VAGUE = re.compile(
    r"(?i)\b("
    r"all tests (?:pass|passed)"
    r"|tests (?:pass|passed)"
    r"|everything (?:passes|passed)"
    r"|lgtm"
    r")\b"
)

_RANK = {
    EvidenceTrust.UNVERIFIED: 0,
    EvidenceTrust.AGENT_ASSERTION: 1,
    EvidenceTrust.LOCALLY_REPORTED_EVIDENCE: 2,
    EvidenceTrust.TRUSTED_CI_EVIDENCE: 3,
}

PROTOCOL_LIMIT = (
    "A digest shows that two copies of a payload match. "
    "It does not prove a command ran or that the status is true. "
    "TRUSTED_CI_EVIDENCE requires an attestation starting with 'ci:', a revision, "
    "a tool name, and an exit code."
)


def classify_trust(item: VerificationEvidence) -> EvidenceTrust:
    """Return the highest trust the fields support, never a higher claimed label."""

    vague = bool(item.details and _VAGUE.search(item.details))
    has_pointer = bool(item.evidence_ref.strip() and item.environment.strip() and item.timestamp)
    has_tool = bool(item.tool_name.strip() and item.exit_code is not None)
    if (
        item.attestation.strip().startswith("ci:")
        and item.revision.strip()
        and has_tool
        and not vague
    ):
        derived = EvidenceTrust.TRUSTED_CI_EVIDENCE
    elif has_pointer and not vague:
        derived = EvidenceTrust.LOCALLY_REPORTED_EVIDENCE
    elif item.status is CheckStatus.PASS:
        derived = EvidenceTrust.AGENT_ASSERTION
    else:
        derived = EvidenceTrust.UNVERIFIED
    claimed = item.trust
    if claimed is None or _RANK[claimed] > _RANK[derived]:
        return derived
    return claimed


def effective_status(item: VerificationEvidence, risk: RiskLevel) -> CheckStatus:
    """Drop a pass that contradicts its exit code or is only a sentence."""

    status = item.status
    if item.exit_code not in (None, 0) and status is CheckStatus.PASS:
        return CheckStatus.INCONCLUSIVE
    if item.exit_code == 0 and status is CheckStatus.FAIL:
        return CheckStatus.INCONCLUSIVE
    trust = classify_trust(item)
    weak = trust in {EvidenceTrust.AGENT_ASSERTION, EvidenceTrust.UNVERIFIED}
    if status is CheckStatus.PASS and weak and RISK_RANK[risk] >= RISK_RANK[RiskLevel.MEDIUM]:
        return CheckStatus.INCONCLUSIVE
    return status


def revision_problem(evidence: Sequence[VerificationEvidence], expected: str) -> str:
    revisions = sorted({item.revision for item in evidence if item.revision.strip()})
    if expected.strip():
        mismatched = sorted(
            item.check_name
            for item in evidence
            if item.revision.strip() and item.revision.strip() != expected.strip()
        )
        if mismatched:
            return f"Evidence revision does not match {expected.strip()}: " + ", ".join(mismatched)
    if len(revisions) > 1:
        return "Evidence records name different revisions: " + ", ".join(revisions)
    return ""


def integrity_from_records(
    evidence: Sequence[VerificationEvidence],
    risk: RiskLevel,
    problem: str,
) -> tuple[CheckStatus, str]:
    """Judge the records themselves. A self-issued PASS name is not consulted."""

    if problem:
        return CheckStatus.INCONCLUSIVE, problem
    if not evidence:
        return CheckStatus.NOT_RUN, "No evidence records were submitted."
    weak: list[str] = []
    saw_local = False
    for item in evidence:
        if item.status in {CheckStatus.NOT_RUN, CheckStatus.NOT_APPLICABLE}:
            continue
        if item.status is CheckStatus.PASS:
            trust = classify_trust(item)
            if trust in {EvidenceTrust.AGENT_ASSERTION, EvidenceTrust.UNVERIFIED}:
                weak.append(item.check_name)
            elif trust is EvidenceTrust.LOCALLY_REPORTED_EVIDENCE:
                saw_local = True
            continue
        if item.status is CheckStatus.FAIL and (
            not item.evidence_ref.strip() or not item.environment.strip()
        ):
            weak.append(item.check_name)
    if weak:
        names = ", ".join(sorted(set(weak)))
        return (
            CheckStatus.INCONCLUSIVE,
            "These records are missing protocol fields or are only a claim: "
            f"{names}. A sentence such as 'all tests pass' is not a result.",
        )
    passes = [item for item in evidence if item.status is CheckStatus.PASS]
    needs_ci = saw_local or any(
        classify_trust(item) is not EvidenceTrust.TRUSTED_CI_EVIDENCE for item in passes
    )
    if risk is RiskLevel.CRITICAL and passes and needs_ci:
        return (
            CheckStatus.INCONCLUSIVE,
            "CRITICAL work needs TRUSTED_CI_EVIDENCE on every passing record. "
            "A local report is not that attestation.",
        )
    return (
        CheckStatus.PASS,
        "Passing records have an environment, a timestamp, and a reference. " + PROTOCOL_LIMIT,
    )
