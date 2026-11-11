"""Frontend, UI, and accessibility policies."""

from engineering_guardian.policies.model import Policy

POLICIES: tuple[Policy, ...] = (
    Policy(
        id="frontend.react",
        family="frontend",
        summary="React UI stays accessible, predictable, and cheap to render.",
        applies_when="React components are in the change.",
        frameworks=["react"],
        mandatory=[
            "Render semantic elements. A clickable div is not a button.",
            "Give every image an alt attribute and every form control a label.",
            "Provide a stable key for list items from the item identity, not the array index, when the list can change.",
            "Do not inject HTML from data. Render text or a sanitized, reviewed subset.",
            "Keep state updates out of render. Derive values or move the work into an event or effect with a real dependency.",
        ],
        recommended=[
            "Split a large list only after a measurement shows render cost.",
            "Reuse the existing component and token set before adding a new visual variant.",
        ],
        anti_patterns=[
            "outline: none without a visible focus replacement.",
            "An effect that fetches on every render because its dependency is a new object.",
            "A screenshot-free claim that the layout looks correct.",
        ],
        verification=[
            "Render the page, exercise the changed interaction, and run an accessibility checker.",
            "Inspect 375, 768, 1280, and 1440 pixel widths when layout changed.",
        ],
        evidence=[
            "Accessibility report, browser console status, and screenshot references captured by the coding agent.",
        ],
        references=[
            "React documentation on lists and rendering",
            "https://react.dev/",
        ],
    ),
    Policy(
        id="frontend.ui",
        family="frontend",
        summary="Interfaces have hierarchy, states, and a responsive layout that can be checked.",
        applies_when="User-facing web, frontend, or React work.",
        application_types=["web", "frontend"],
        frameworks=["react"],
        categories=["ui"],
        selector_mode="any",
        mandatory=[
            "Use the product's existing type, color, and spacing tokens. Do not invent a parallel palette for one screen.",
            "Every view has a loading state, an empty state, and an error state when data can be absent or fail.",
            "Destructive actions require confirmation or undo.",
            "Keyboard users can reach and operate every new control, and focus remains visible.",
            "Layout is checked at 375, 768, 1280, and 1440 pixel widths, including overflow, tables, menus, and dialogs.",
            "Target WCAG 2.2 AA: contrast, names, semantic structure, and accessible errors.",
        ],
        recommended=[
            "Honor prefers-reduced-motion for non-essential animation.",
            "Keep information density even: group related controls and leave space between groups.",
        ],
        anti_patterns=[
            "Color as the only signal for status.",
            "A control with no accessible name.",
            "Declaring the design correct because the component compiled.",
        ],
        verification=[
            "Coding agent captures screenshots and runs an accessibility checker. Guardian does not see pixels.",
            "Keyboard walk-through of the changed flow and a console-error check.",
        ],
        evidence=[
            "Screenshot references per viewport, accessibility results, and notes from the interaction pass.",
        ],
        references=[
            "WCAG 2.2 AA, https://www.w3.org/WAI/standards-guidelines/wcag/",
            "https://web.dev/articles/vitals",
        ],
    ),
)
