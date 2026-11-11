"""UI review contracts. Guardian does not look at pixels."""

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
)


def visual_plan() -> list[str]:
    return [f"{index}. {step}" for index, step in enumerate(VISUAL_PLAN, start=1)]


def design_rubric() -> list[str]:
    return list(DESIGN_RUBRIC)
