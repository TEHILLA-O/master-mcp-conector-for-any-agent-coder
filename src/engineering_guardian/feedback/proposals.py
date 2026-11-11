"""A reviewable policy change. applied is always false."""

import hashlib

from engineering_guardian.models.assurance import PolicyProposalRequest, PolicyProposalResult
from engineering_guardian.policies.version import POLICY_VERSION, PREVIOUS_POLICY_VERSION

_STEPS = [
    "Validate the proposal against the current policy schema.",
    "Run the policy regression tests.",
    "Complete a security review of the wording and the gates it changes.",
    "Compare a benchmark sample before and after the change.",
    "Obtain the required approval and commit the change in version control.",
]

_LIMITATIONS = [
    "This call does not modify the catalog.",
    "Model-written feedback is not approval.",
    f"The enforced catalog remains {POLICY_VERSION}. Rollback target is {PREVIOUS_POLICY_VERSION}.",
]


def propose_policy_change(request: PolicyProposalRequest) -> PolicyProposalResult:
    material = f"{request.policy_id}|{request.proposed_change}|{POLICY_VERSION}"
    proposal_id = "P-" + hashlib.sha256(material.encode()).hexdigest()[:12]
    return PolicyProposalResult(
        proposal_id=proposal_id,
        policy_id=request.policy_id,
        from_version=POLICY_VERSION,
        proposed_version=f"{POLICY_VERSION}+proposal",
        applied=False,
        approval_steps=_STEPS,
        rollback_to=PREVIOUS_POLICY_VERSION,
        limitations=_LIMITATIONS,
    )
