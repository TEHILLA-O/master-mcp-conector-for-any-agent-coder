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
            "Keyboard users can reach every control with Tab and Shift+Tab. Focus stays visible. Escape closes dialogs. Focus is not trapped except in a modal that returns focus on close.",
            'Every image has an alt attribute: alt text that describes the image, or alt="" when it is decorative.',
            'Informative images have meaningful alt text. Decorative images use alt="".',
            "Layout is checked at 375, 768, 1280, and 1440 pixel widths, including overflow, tables, menus, and dialogs.",
            "Target WCAG 2.2 AA: contrast, names, semantic structure, and accessible errors.",
            "Text contrast meets WCAG AA: at least 4.5:1 for normal text and 3:1 for large text and UI components.",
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
            "A dialog that cannot be closed with Escape, or a keyboard trap with no way out.",
            "Body text below 4.5:1 contrast, or a UI component below 3:1 contrast.",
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
            "The keyboard and alt text rule was strengthened from: Source: Instagram reel by Omer | AI & Startups (@omerkhaaan), 14 December 2026, https://www.instagram.com/reel/Dg75BdYoAUQ/. The reel's closing checklist: spend caps and rate limits, keyboard and alt text, row level security on every table, consent before texting, and no self triggering functions. Figures and claims in the reel are the creator's and are not verified here.",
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
    Policy(
        id="frontend.ui-support-patterns",
        family="frontend",
        summary="Twenty recommended UX support patterns that make a production app feel fast, forgiving, and native. Each is a best practice, not a failing check.",
        applies_when="User facing web, frontend, React, or mobile work where the pattern fits the product.",
        application_types=["web", "frontend"],
        frameworks=["react"],
        categories=["ui"],
        selector_mode="any",
        mandatory=[
            "Every pattern below respects prefers-reduced-motion and keeps keyboard and screen reader access.",
        ],
        recommended=[
            "Skeleton loaders. Show grey blocks in the shape of the real layout while content loads, built from the same component as the loaded state so nothing jumps. Show them only when loading takes longer than about 300ms.",
            "Optimistic updates. Small actions such as likes, checkboxes, and renames update the screen at once and roll back with an error if the request fails, for example with useOptimistic in React 19. Never for payments.",
            "Command menu. Cmd K or Ctrl K opens a search of every page and action that works with the keyboard alone, in apps people use every day.",
            "Shortcut hints. Show each action's keyboard shortcut in menus, tooltips, and the command menu, with the Command symbol on Mac and Ctrl elsewhere. Shortcuts do not fire while someone is typing in a field.",
            'Undo toast. For reversible actions such as delete or archive, act at once and show an Undo toast for 5 to 10 seconds, backed by a soft delete or a delayed request. The toast has role="status".',
            "Restore. Recorded as spoken, restore functionality. When a person returns to a screen, restore the cached data, scroll position, and form state at once instead of a blank spinner. This matches the stale half of stale while revalidate on the source list.",
            "Revalidate. Show cached data instantly and refetch in the background, again when the window regains focus or the network returns, as in stale while revalidate. Not for balances, stock counts, or anything where old data costs money.",
            "Prerendering. Use speculation rules with eagerness moderate for same site links, leaving out logout and any link that changes data. Check what the router already prefetches first.",
            "Low hash. Recorded as spoken. The call described content hashing for cache busting: put a content hash in static asset file names, serve them with a long immutable cache, and keep the HTML short lived. The matching item on the source list is BlurHash, see the next rule.",
            "Case holder. Recorded as spoken. Most likely the placeholder half of BlurHash placeholders on the source list: store a BlurHash or ThumbHash with each uploaded image and show the blur at the image's exact size while the real image loads. Confirm with the owner before enforcing another meaning.",
            "View transitions. Recorded as spoken, value transition. Use document.startViewTransition for changes on one page, @view-transition { navigation: auto; } between pages, and the same view-transition-name on elements that move between them. Keep them under 300ms.",
            "Swipe to dismiss sheets. Bottom sheets follow the finger and close on distance or a quick flick, for example presentationDetents in SwiftUI, @gorhom/bottom-sheet in React Native, or Vaul on the web. Keep a close button too.",
            "Interruptible animations. Use springs or CSS transitions that turn around from their current position and speed when interrupted. No CSS keyframes on anything a person can interrupt, and never block input while something animates. See frontend.design-engineering.",
            "Predictable back navigation. Back always returns to the previous screen and state. On Android, move back handling to OnBackPressedCallback or PredictiveBackHandler so the back swipe can preview the previous screen.",
            "Hit slop. Every tap target is at least 44 by 44 points on iOS and 48 by 48 dp on Android, even when the icon is smaller, using hitSlop or padding, without overlapping its neighbours.",
            "Safe area insets. Use viewport-fit=cover and env(safe-area-inset-*) on the web, or react-native-safe-area-context in React Native, so nothing tappable sits under the notch, the Dynamic Island, or the home indicator.",
            'One time code autofill. Use one input with autocomplete="one-time-code" and inputmode="numeric" (textContentType oneTimeCode on iOS), and end the text message with a line such as @yourdomain.com #123456.',
            "Tabular numbers. Use font-variant-numeric: tabular-nums on timers, prices, counters, and table columns so digits do not shift.",
            "Balanced headlines. Use text-wrap: balance on headings and short titles, and text-wrap: pretty on paragraphs.",
            "Continuous corners. Recorded as spoken, continue corners. Use one consistent corner radius scale, and continuous corners where the platform supports them: the .continuous style in SwiftUI and UIKit, or corner-shape: squircle next to border-radius on the web, which other browsers ignore.",
        ],
        anti_patterns=[
            "A spinner on a blank screen where the layout is already known.",
            "A confirm dialog for an action that could have been undone.",
            "An optimistic update on a payment.",
        ],
        verification=[
            "List each of the twenty patterns as built, already done, or skipped with a reason, and name the files for each built one.",
        ],
        evidence=[
            "The pattern list with file references and browser or device notes. Guardian does not see pixels."
        ],
        references=[
            "Requested by the owner on 3 December 2026 as twenty UI support rules for production apps.",
            "Source list matching the spoken items: Murphmaxxing, 20 UX details the best apps use, https://www.murphmaxxing.com/vault/20-ux-details-best-apps",
            "Related: frontend.ui requires loading, empty, and error states and confirm or undo on destructive actions. frontend.design-engineering covers motion. frontend.visual-craft-and-antipatterns covers visual rules.",
            "MDN: View Transition API, font-variant-numeric, text-wrap, env() safe area insets",
        ],
    ),
    Policy(
        id="frontend.ui-slop-workflow",
        family="frontend",
        summary="UI polish follows a three-step order: a distinct design direction, interface refinement, then purposeful animation. These steps are recommended, not a failing check.",
        applies_when="User-facing web, frontend, or React work, including landing pages, dashboards, and visual polish.",
        application_types=["web", "frontend"],
        frameworks=["react"],
        categories=["ui"],
        selector_mode="any",
        mandatory=[
            "When polishing user-facing UI, follow the three-step order: design direction, then interface refinement, then purposeful animation.",
        ],
        recommended=[
            "Step 1: establish a distinct design direction and flag generic UI slop, such as purple gradients and default fonts.",
            "Step 2: refine accessibility, layout, copy, typography, colour, polish, and motion.",
            "Step 3: apply only purposeful animations and remove unnecessary ones.",
            "Related: frontend.visual-craft-and-antipatterns covers visual anti patterns, frontend.design-engineering covers motion rules, and general.bundled-skills recommends the matching shared skills.",
        ],
        anti_patterns=[
            "A purple gradient and a default font used as the design direction.",
            "Animation added before the layout, copy, and accessibility are refined.",
            "Decorative motion kept because it was already there.",
        ],
        verification=[
            "A review note that records the design direction, the refinement findings, and which animations were kept or removed.",
        ],
        evidence=[
            "The three-step review notes. Guardian does not see pixels.",
        ],
        references=[
            "Inspired by Impeccable (https://impeccable.style/), Better Interface Skills (https://github.com/jakubkrehel/skills), and Emil Kowalski's animation skills (https://github.com/emilkowalski/skills).",
            "Source: YouTube video by The Coding Sloth, 4 December 2026, https://youtu.be/e4fd9cG3N2Q, titled AI Skills That ACTUALLY Stop The Slop. Figures and claims in the video are the creator's and are not verified here.",
        ],
    ),
)
