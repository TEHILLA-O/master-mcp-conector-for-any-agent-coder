"""UI review contracts. Guardian does not look at pixels."""

# Interaction checks adapt Emil Kowalski's emil-design-eng skill:
# https://github.com/emilkowalski/skills (MIT License).

from engineering_guardian.models.contracts import Finding, InteractionReviewRow
from engineering_guardian.policies.frontend.ui import DESIGN_ENGINEERING_RUBRIC, VISUAL_PLAN_CRAFT

VIEWPORTS = (375, 768, 1280, 1440)

DESIGN_RUBRIC: tuple[str, ...] = (
    "Hierarchy: the primary action and the page title are identifiable within a few seconds.",
    "Type and spacing: the screen uses the existing type and spacing scale, with aligned groups.",
    "Density: related controls sit together and unrelated groups are separated.",
    "Color: status is not conveyed by color alone, and text contrast meets WCAG 2.2 AA.",
    "States: loading, empty, error, and success are each visible when the data can be in that state.",
    "Keyboard: every new control can be reached and operated, and focus is visible.",
    "Responsive: nothing overlaps, clips, or requires horizontal scrolling at 375, 768, 1280, and 1440.",
    "Motion: non-essential animation is reduced when the user prefers reduced motion.",
    *DESIGN_ENGINEERING_RUBRIC,
)

VISUAL_PLAN: tuple[str, ...] = (
    "Identify the product's existing visual direction and reuse its tokens.",
    "Run the application and open the changed view.",
    "Capture screenshots at 375, 768, 1280, and 1440 pixel widths.",
    "Complete the primary task with the keyboard and with a pointer.",
    "Run an accessibility checker and record each rule result.",
    "Read the browser console and fix errors caused by this change.",
    "Apply the design rubric to the screenshots you captured. Submit the rubric notes as evidence.",
    "Send the screenshot references and checker results back to guardian_review_ui. Do not describe a screenshot Guardian has not been given.",
    *VISUAL_PLAN_CRAFT,
)

# Before / After / Why rows for patterns guardian_review_ui can see in submitted text.
# Wording follows Emil Kowalski's emil-design-eng review table.
_INTERACTION_ROWS: dict[str, tuple[str, str, str]] = {
    "transition-all": (
        "`transition: all`",
        "`transition: transform 200ms var(--ease-out)`",
        "Specify exact properties. `all` also animates layout.",
    ),
    "scale-from-zero": (
        "`transform: scale(0)`",
        "`transform: scale(0.95); opacity: 0`",
        "Nothing in the real world appears from nothing.",
    ),
    "ease-in-ui": (
        "`ease-in` on a UI element",
        "A strong `ease-out` curve, such as `cubic-bezier(0.23, 1, 0.32, 1)`",
        "`ease-in` starts slow and feels sluggish. `ease-out` moves immediately.",
    ),
    "popover-origin-center": (
        "`transform-origin: center` on a popover",
        "`transform-origin` from the trigger, or `var(--transform-origin)`",
        "Popovers scale from their trigger. Modals stay centered.",
    ),
    "hover-not-gated": (
        "Hover animation without a pointer media query",
        "`@media (hover: hover) and (pointer: fine)`",
        "Touch devices fire hover on tap.",
    ),
    "reduced-motion": (
        "Motion with no `prefers-reduced-motion` path",
        "Keep opacity and color. Remove movement under `prefers-reduced-motion`.",
        "Reduced motion means gentler animation. Opacity and color that aid comprehension can stay.",
    ),
    "ui-motion-duration": (
        "Duration over 300ms on ordinary UI",
        "150-250ms for UI. Up to 500ms for modals, drawers, and sheets. Toasts may use 400ms.",
        "A shorter transition feels more responsive. Those surfaces are the documented exceptions.",
    ),
}


def _cell(value: str) -> str:
    return value.replace("|", "\\|").replace("\n", " ")


def interaction_review(findings: list[Finding]) -> tuple[list[InteractionReviewRow], str]:
    """Build the required Before / After / Why table from matched design-engineering findings."""

    rows: list[InteractionReviewRow] = []
    seen: set[str] = set()
    for finding in findings:
        rule_id, _separator, _digest = finding.id.removeprefix("F-").rpartition("-")
        if rule_id in seen or rule_id not in _INTERACTION_ROWS:
            continue
        seen.add(rule_id)
        before, after, why = _INTERACTION_ROWS[rule_id]
        rows.append(InteractionReviewRow(before=before, after=after, why=why))
    lines = ["| Before | After | Why |", "| --- | --- | --- |"]
    lines.extend(f"| {_cell(row.before)} | {_cell(row.after)} | {_cell(row.why)} |" for row in rows)
    return rows, "\n".join(lines)


def visual_plan() -> list[str]:
    return [f"{index}. {step}" for index, step in enumerate(VISUAL_PLAN, start=1)]


def design_rubric() -> list[str]:
    return list(DESIGN_RUBRIC)
