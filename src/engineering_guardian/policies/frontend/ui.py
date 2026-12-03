"""Frontend, UI, and accessibility policies."""

# Design-engineering rules adapt Emil Kowalski's emil-design-eng skill:
# https://github.com/emilkowalski/skills (MIT License).

from engineering_guardian.policies.model import Policy
from engineering_guardian.policies.primitives import PRIMITIVES_RULE

# Emil Kowalski, emil-design-eng (https://github.com/emilkowalski/skills, MIT License).
DESIGN_ENGINEERING_SOURCE = (
    "Design-engineering rules adapt Emil Kowalski's emil-design-eng skill, "
    "https://github.com/emilkowalski/skills (MIT License)."
)

DESIGN_ENGINEERING_RULES: tuple[str, ...] = (
    PRIMITIVES_RULE,
    "Do not animate keyboard-initiated actions or anything a person uses 100 or more times a day. "
    "Shorten or remove frequent hover and list motion. Occasional UI such as modals, drawers, and "
    "toasts can use a standard transition. Rare, first-time moments can add delight.",
    "Give every animation a purpose: spatial consistency, state indication, explanation, feedback, "
    "or avoiding a jarring change. Skip motion whose only purpose is that it looks cool when people "
    "will see it often.",
    "Enter and exit with a strong ease-out, such as cubic-bezier(0.23, 1, 0.32, 1). Use ease-in-out "
    "for on-screen movement, ease for hover or color, and linear for constant motion. Built-in CSS "
    "easings are too weak for UI. Never use ease-in for UI.",
    "Keep ordinary UI motion under 300ms. Button press feedback is 100-160ms, tooltips and small "
    "popovers 125-200ms, and dropdowns and selects 150-250ms. Modals, drawers, and sheets may run "
    "200-500ms. Toasts may use about 400ms. Name transform and opacity in the transition. "
    "Do not use transition: all.",
    "Do not animate an entrance from scale(0). Start at scale(0.95) or higher and fade opacity. "
    "Pressable controls use transform: scale(0.97) on :active.",
    "Popovers, tooltips, dropdowns, and menus scale from the trigger. Set transform-origin from the "
    "trigger, or use var(--transform-origin). Modals stay centered.",
    "Prefer CSS transitions over keyframes when the UI can be interrupted or retriggered. Animate "
    "transform and opacity. Leave width, height, margin, and padding alone. Drive a drag by setting "
    "transform on the element, rather than updating a CSS variable on a parent of many children.",
    "Tooltips wait before the first open, then open neighboring tooltips immediately with no animation.",
    "Honor prefers-reduced-motion by removing movement and keeping opacity or color that aid "
    "comprehension. Gate hover motion behind @media (hover: hover) and (pointer: fine).",
    "Review interaction issues as one markdown table with columns Before, After, and Why, one row "
    "per issue.",
)

DESIGN_ENGINEERING_RECOMMENDED: tuple[str, ...] = (
    "Use springs for drag with momentum, interruptible gestures, and decorative pointer tracking. "
    "Keep bounce in the 0.1-0.3 range and out of ordinary UI.",
    "Use @starting-style for entry when the supported browsers allow it. Otherwise set a data-mounted "
    "or data-starting-style attribute after the first frame.",
    "Move toasts and drawers with a percentage translate of their own size, such as translateY(100%), "
    "instead of a hardcoded pixel distance.",
    "Make the release faster than a deliberate press. Hold-to-delete can take about 2s linear. "
    "The release snaps back in about 200ms ease-out. Exits are slightly faster than enters.",
    "Stagger grouped entrances by 30-80ms between items, with non-uniform delays. Leave the UI "
    "interactive while the stagger plays.",
    "A blur of about 2px, and always under 20px, can mask a crossfade that still looks like two "
    "objects. Heavy blur is expensive, especially in Safari.",
    "Dismiss a drag on velocity (around 0.11) as well as distance. Damp motion past a boundary, "
    "capture the pointer, and ignore extra touch points after the drag starts.",
    "Use clip-path when a reveal, a tab color crossfade, or a comparison slider needs a rectangular mask.",
    "Use the Web Animations API when a predetermined animation needs JavaScript control and "
    "compositor performance. Prefer CSS for predetermined transform and opacity motion while a page loads.",
    "On Motion (formerly Framer Motion) before 14.2, set a full transform string. Shorthand x, y, "
    "scale, and rotate run on the main thread in those versions.",
    "Ship good defaults for easing, timing, and visuals. Match the motion to the component: a "
    "dashboard stays crisp and fast, and a playful component can be slightly bouncier. Review the "
    "motion again the next day, including in slow motion.",
)

DESIGN_ENGINEERING_ANTI_PATTERNS: tuple[str, ...] = (
    "transition: all, or an entrance from scale(0).",
    "ease-in on a dropdown, popover, tooltip, or button.",
    "transform-origin: center on a popover, tooltip, dropdown, or menu. Modals stay centered.",
    "A keyframe animation on a toast or other control the user can trigger again before it finishes.",
    "A hover transform with no @media (hover: hover) and (pointer: fine) gate.",
    "Animation on a keyboard shortcut or command palette.",
    "A hand-rolled dialog, popover, tooltip, listbox, or switch when an accessible primitive or "
    "design-system component already fits.",
)

DESIGN_ENGINEERING_RUBRIC: tuple[str, ...] = (
    "Motion: keyboard-initiated actions are instant, and frequent actions are shortened or still.",
    "Purpose: each animation is spatial, stateful, explanatory, feedback, or there to avoid a jarring change.",
    "Easing: enter and exit use a strong ease-out. ease-in is absent from UI motion.",
    "Duration: ordinary UI motion stays under 300ms. Modals, drawers, and sheets stay within 500ms. Toasts may use about 400ms.",
    "Properties: transitions name transform and opacity. transition: all is absent.",
    "Entry: entrances start at scale(0.95) or higher with opacity, never scale(0).",
    "Press: pressable controls scale to about 0.97 on active, within 100-160ms.",
    "Origin: popovers and tooltips scale from the trigger. Modals stay centered.",
    "Interruptible: retriggered UI uses CSS transitions on transform and opacity, not keyframes.",
    "Tooltips: the first tooltip may delay. Later tooltips in the group open instantly.",
    "Reduced motion: prefers-reduced-motion removes movement and keeps opacity or color that aid comprehension.",
    "Hover: hover-only motion sits inside @media (hover: hover) and (pointer: fine).",
    "Primitives: an existing accessible, design-system, or platform primitive is used where one fits.",
    "Review format: interaction issues are one markdown table with columns Before, After, and Why.",
)

VISUAL_PLAN_CRAFT: tuple[str, ...] = (
    "Decide whether each motion should exist. Leave keyboard-initiated actions instant.",
    "Check easing, duration, press feedback, and popover origin against the design-engineering rules.",
    "Confirm prefers-reduced-motion removes movement, and hover motion is limited to fine pointers that can hover.",
    "Record interaction issues in one markdown table with columns Before, After, and Why.",
    "Use an existing primitive where one fits. A purpose-built control is appropriate where no primitive fits.",
)


def design_engineering_guidance() -> list[str]:
    """Rules, anti-patterns, and recommended practice returned with UI plans and reviews."""

    return [
        *DESIGN_ENGINEERING_RULES,
        *(f"Avoid: {item}" for item in DESIGN_ENGINEERING_ANTI_PATTERNS),
        *DESIGN_ENGINEERING_RECOMMENDED,
        DESIGN_ENGINEERING_SOURCE,
    ]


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
            PRIMITIVES_RULE,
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
            PRIMITIVES_RULE,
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
    Policy(
        id="frontend.design-engineering",
        family="frontend",
        summary="Interface motion is purposeful, interruptible, and gentle under reduced motion.",
        applies_when="User-facing web, frontend, or React work, including motion and polish.",
        application_types=["web", "frontend"],
        frameworks=["react"],
        categories=["ui"],
        selector_mode="any",
        mandatory=list(DESIGN_ENGINEERING_RULES),
        recommended=list(DESIGN_ENGINEERING_RECOMMENDED),
        anti_patterns=list(DESIGN_ENGINEERING_ANTI_PATTERNS),
        verification=[
            "Record each interaction issue in a markdown table with columns Before, After, and Why.",
            "Play the motion slowed down. Check press feedback, popover origin, tooltip timing, and a keyboard path with no animation.",
            "Confirm prefers-reduced-motion removes movement on the changed elements.",
        ],
        evidence=[
            "The Before, After, and Why table for issues found, plus browser notes for the interaction that changed. Guardian does not open screenshots.",
        ],
        references=[
            "Emil Kowalski, emil-design-eng, https://github.com/emilkowalski/skills (MIT License)",
            "https://easing.dev/",
            "WCAG 2.2 AA, https://www.w3.org/WAI/standards-guidelines/wcag/",
        ],
    ),
    Policy(
        id="frontend.visual-craft-and-antipatterns",
        family="frontend",
        summary="Visual design avoids the common AI generated look and gives each screen a clear header, depth, light, motion, and one real detail. Each rule is a warning if not followed for production apps.",
        applies_when="User-facing web, frontend, or React work, including landing pages, dashboards, and visual polish.",
        application_types=["web", "frontend"],
        frameworks=["react"],
        categories=["ui"],
        selector_mode="any",
        mandatory=[
            "Warning if not followed for production apps: each rule below is a warning on a production app when it is not followed.",
            "Kill cream plus orange colour schemes. Do not default to a cream background with an orange accent.",
            "Drop sheriff and grow tax. Recorded as spoken on the call. Treat it as a design anti pattern to avoid, and ask the owner what it means before enforcing a specific interpretation.",
            "No fake dashboard. Do not present placeholder or mock data as if it were real.",
            "Something to stand on. Give every element a solid visual foundation: a surface, alignment, and spacing that anchor it rather than leaving it floating.",
            "Depth with far, mid, and close layers. Build a background layer, a content layer, and a foreground layer so the screen has depth.",
            "One light source. Keep shadows and highlights consistent with a single light direction.",
            "Huge clear header. Make the main heading large and immediately readable.",
            "One production detail that feels real. Include at least one specific, true detail, such as a real figure, a real state, or a real label, so the screen does not feel generic.",
            "Make it move. Include purposeful motion or animation, within the design engineering motion rules and reduced motion.",
        ],
        recommended=[
            "Review the rendered page in a browser and list each rule as pass or warning.",
        ],
        anti_patterns=[
            "Warning if not followed for production apps: purple gradients.",
            "Warning if not followed for production apps: gradient text.",
            "Warning if not followed for production apps: glow effects.",
            "Warning if not followed for production apps: a glossy blob.",
            "Warning if not followed for production apps: emoji in navigation.",
            "Warning if not followed for production apps: filler content above the headline.",
            "Warning if not followed for production apps: copy that over explains what the product does.",
            "Warning if not followed for production apps: hype words.",
            "Warning if not followed for production apps: everything centred.",
            "Warning if not followed for production apps: more than one main button competing for attention.",
            "Warning if not followed for production apps: fake reviews.",
            "Warning if not followed for production apps: spacing off a four point grid.",
            "Warning if not followed for production apps: peeled corners.",
            "Warning if not followed for production apps: a missing inner border or frame. Recorded as spoken, no inner border or frame.",
            "Warning if not followed for production apps: a start banner.",
            "Warning if not followed for production apps: tiny all caps text.",
            "Warning if not followed for production apps: icon boxes.",
            "Warning if not followed for production apps: a card that says something generic.",
            "Warning if not followed for production apps: bouncing animations.",
            "Warning if not followed for production apps: one overdone bright highlight.",
        ],
        verification=[
            "A browser screenshot review that checks each design rule and each anti pattern, and marks misses as warnings for production.",
        ],
        evidence=["The screenshot references and the list of rules marked pass or warning."],
        references=[
            "Requested by the owner on 3 December 2026 for the Engineering Guardian UI section.",
            "Pairs with frontend.design and frontend.design-engineering. Guardian does not see pixels.",
        ],
    ),
)
