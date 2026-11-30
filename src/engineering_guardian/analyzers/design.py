"""Design guidance from product context and evidence the agent actually captured.

Guardian does not inspect pixels. A checklist item without a reference is not a pass.
"""

from engineering_guardian.models.assurance import (
    DesignChecklistItem,
    DesignRequest,
    DesignResult,
)
from engineering_guardian.models.enums import CheckStatus

# Motion lines adapt Emil Kowalski's emil-design-eng skill:
# https://github.com/emilkowalski/skills (MIT License).
_PROMPTS = [
    "Check layout hierarchy against the primary journey, not against a generic dashboard.",
    "Use the declared type scale, spacing, and color. Do not add a one-off palette.",
    "Include empty, loading, and error states where data can be missing or fail.",
    "Keep focus visible and do not use color as the only status signal.",
    "Check 375, 768, 1280, and 1440 pixel widths when the layout changed.",
    "Use primitives when needed. Prefer an existing accessible primitive, design-system component, "
    "or framework built-in when one fits.",
    "Motion follows the design-engineering rules: strong ease-out, no transition: all, no scale(0), "
    "press feedback, trigger-origin popovers, and reduced motion.",
]

LIMITATIONS = [
    "guardian_inspected_pixels is false. A text policy did not judge the screen.",
    "Checklist rows are the coding agent's report. A row without an evidence reference is inconclusive.",
    "Subjective quality is not scored.",
]


def review_design(request: DesignRequest) -> DesignResult:
    missing: list[str] = []
    if request.product is None:
        missing.extend(
            [
                "Product category",
                "Audience",
                "Primary journey",
                "Visual identity or the existing design system",
            ]
        )
    checklist: list[DesignChecklistItem] = []
    for item in request.checklist:
        status = item.status
        notes = item.notes
        if status is CheckStatus.PASS and not item.evidence_ref.strip():
            status = CheckStatus.INCONCLUSIVE
            notes = (notes + " " if notes else "") + "No evidence reference was attached."
        checklist.append(item.model_copy(update={"status": status, "notes": notes.strip()}))
    supplied = bool(request.screenshots) or any(
        item.evidence_ref.strip() for item in request.browser_results
    )
    guidance: list[str] = []
    if request.product is not None:
        identity = (
            request.product.design_system
            or request.product.visual_identity
            or "the existing system"
        )
        guidance.append(
            f"Design for {request.product.audience} completing: {request.product.primary_journey}. "
            f"Follow {identity}."
        )
        guidance.extend(_PROMPTS)
        if request.product.density:
            guidance.append(f"Match the declared density: {request.product.density}.")
    if supplied:
        guidance.append(
            "Browser or screenshot references were supplied by the coding agent. "
            "Guardian did not open them and did not assign a visual score."
        )
    elif request.product is not None:
        guidance.append(
            "Capture the changed views in a browser before calling the visual result verified."
        )
    return DesignResult(
        guardian_inspected_pixels=False,
        agent_supplied_visual_evidence=supplied,
        missing_context=missing,
        checklist=checklist,
        guidance=guidance,
        limitations=LIMITATIONS,
    )
