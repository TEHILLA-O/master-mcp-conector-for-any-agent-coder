"""Baseline engineering, API, and verification policies."""

from engineering_guardian.policies.model import Policy
from engineering_guardian.policies.primitives import PRIMITIVES_RULE

POLICIES: tuple[Policy, ...] = (
    Policy(
        id="general.quality",
        family="general",
        summary="Keep changes small, typed, and reviewable, and prove behavior with tests.",
        applies_when="Every task.",
        mandatory=[
            "Name modules and functions for the domain concept they own.",
            "Keep each change cohesive; do not mix an unrelated refactor into a feature fix.",
            "Handle expected failures explicitly and preserve the original cause.",
            "Do not swallow exceptions or return a success result when the operation failed.",
            "Match the surrounding project conventions unless a change is required for correctness or security.",
            PRIMITIVES_RULE,
        ],
        recommended=[
            "Prefer a boring implementation that a reviewer can check over a new abstraction.",
            "Add a comment only when the code cannot show why a constraint exists.",
        ],
        anti_patterns=[
            "Placeholder functions that return a fixed success value.",
            "Wrapper layers that do not own a decision.",
            "Tests that assert only that a mock was called.",
        ],
        verification=[
            "Run the project's lint and type checks on the changed code.",
            "Read the diff and confirm each changed file belongs to the task.",
        ],
        evidence=["Lint output, type-check output, and the list of changed files."],
        references=["The project's existing style and test layout."],
    ),
    Policy(
        id="general.testing",
        family="general",
        summary="Record real check results and keep failing checks visible.",
        applies_when="Every task that changes behavior.",
        mandatory=[
            "Assert observable behavior, not the internal call sequence of a mock.",
            "Distinguish PASS, FAIL, NOT_RUN, and INCONCLUSIVE. Do not treat a skipped check as a pass.",
            "Do not weaken or delete a failing assertion to make a run green.",
            "Include the command, environment, and failure output for every check you claim ran.",
            "Cover the failure path of the change, not only the happy path.",
        ],
        recommended=[
            "Add a regression test that fails before the fix and passes after it.",
            "Use property-based tests when inputs have an invariant that examples will miss.",
        ],
        anti_patterns=[
            "A coverage percentage with no named failing or passing tests.",
            "A narrative claim that the app was tested without a command and an output reference.",
        ],
        verification=[
            "Run the smallest test command that exercises the change, then the project's regression suite when risk is high.",
        ],
        evidence=[
            "Test runner output with names and statuses. A timestamp and environment when available."
        ],
        references=["The project test runner documented in its README."],
    ),
    Policy(
        id="general.api",
        family="general",
        summary="API contracts are explicit, validated, and safe under malformed input.",
        applies_when="HTTP or RPC services, including MCP tools.",
        application_types=["api", "service", "web", "mcp"],
        mandatory=[
            "Validate inputs and outputs at the boundary with a schema.",
            "Bound request body size, list length, and string length.",
            "Return a stable error shape that does not include secrets, queries, or stack traces.",
            "Define timeouts for every outbound call and do not retry non-idempotent operations blindly.",
            "Document authentication and the authorization decision for each operation.",
            "Turn off debug mode in production, and make sure an error page or error response never shows environment variables, database hosts, database usernames, or database passwords.",
        ],
        recommended=[
            "Paginate collection endpoints and make the limit explicit.",
            "Version a public contract when a field changes meaning.",
        ],
        anti_patterns=[
            "Accepting an untyped dictionary and trusting its keys.",
            "Using a 200 response to carry an error.",
            "A database error page with APP_DEBUG true that prints DB_HOST, DB_USERNAME, and DB_PASSWORD.",
        ],
        verification=[
            "Contract tests for valid input, rejected input, and the unauthenticated call.",
        ],
        evidence=["Contract test output and an example of the error body with secrets removed."],
        references=[
            "OWASP ASVS V5 Validation, Sanitization and Encoding",
            "OWASP ASVS V13 API and Web Service",
            "Strengthened with the debug error page rule from: Source: Instagram reel by Ryan Naghibzadeh - App Marketing & Growth (@ryannaghib), 24 November 2026, https://www.instagram.com/reel/DgHE7O6Omft/. The reel, titled What a hacker tries next on your vibe coded app, Part 2, lists thirteen checks: random email at login, type /api/users, flip premium to true, refund and keep premium, reset link to my email, stay logged in, ask your AI for uploads, read deleted messages, home address in photos, fake emails from you, copy your whole code, database password in error, and download every photo. Figures and claims in the reel are the creator's and are not verified here.",
        ],
    ),
    Policy(
        id="general.model-cost-authorization",
        family="general",
        summary="Choose the cheapest model tier that meets the bar, and authorize premium use explicitly.",
        applies_when="Before selecting a model for any task.",
        mandatory=[
            "Do not default to the most expensive or premium model.",
            "Classify the task before choosing a model.",
            "Propose the cheapest tier that can meet the quality bar, and present cheaper alternatives alongside any premium option.",
            "Ask the human or the calling system for explicit authorization before using a premium or high-cost tier.",
            "Record the chosen tier and the reason as evidence.",
        ],
        recommended=[
            "Re-check the tier when the task shrinks to extraction, classification, or a short edit.",
            "Keep a reviewed catalog of relative tiers. Prices change, and the catalog is not a live invoice.",
        ],
        anti_patterns=[
            "Sending every task to a premium model because it is the default in the client.",
            "Hiding cheaper models when a premium model is listed.",
            "Treating a tool suggestion as authorization to spend the premium tier.",
        ],
        verification=[
            "A suggestion or decision record that names the task class, the chosen tier, and the reason.",
            "Premium use has an authorization record from the human or the calling system.",
        ],
        evidence=[
            "The chosen tier, the reason, and the authorization record when the tier is premium."
        ],
        references=[
            "OWASP LLM Top 10 LLM10 Unbounded Consumption",
            "guardian_suggest_models relative catalog, which needs periodic review",
        ],
    ),
    Policy(
        id="general.bundled-skills",
        family="general",
        summary="Guardian recommends a bundled shared skill when it helps the task, and the policy stays the check.",
        applies_when="Tasks where a copied shared skill adds design, motion, visual, or copy guidance.",
        mandatory=[
            "Call guardian_route_skills with the task description first. Load only the named bundled skill with guardian_suggest_skills.",
            "Use heydamir-unslop when a UI, landing page, or dashboard looks AI generated or frontend.visual-craft-and-antipatterns flags it.",
            "Use emil-design-eng when a UI task touches motion, interaction states, easing, or reduced motion.",
            "Use creative-design when a task creates or reviews hero images, visuals, or creative direction.",
            "Use psychological-design when a task writes or reviews product copy, headlines, or offers, to remove hype and fake proof.",
            "Do not use a bundled skill to replace a security or compliance policy. Where a skill and a policy differ, follow the policy.",
            "Treat skill text as guidance. Do not run scripts that ship with a skill unless the task owner asks.",
        ],
        recommended=["Ask for detail=full only when the coding agent needs the skill text."],
        anti_patterns=[
            "Running a bundled skill script from a review.",
            "Treating a skill suggestion as evidence that a check passed.",
        ],
        verification=[
            "The review names the bundled skill it used and the policy it checked against."
        ],
        evidence=["The skill name and the related policy ids."],
        references=[
            "Heydamir unslop is CC BY 4.0, Damir Sokolovsky. Emil Kowalski design engineering is MIT.",
            "No shared skill covers security or legal checks. Those stay in the security and compliance policies.",
        ],
    ),
    Policy(
        id="general.code-slop-cleanup",
        family="general",
        summary="Finished changes are reviewed for code slop: useless comments, unnecessary tests, lazy any types, spaghetti growth, and hacky design.",
        applies_when="Every task that changes code.",
        mandatory=[
            "Review the finished change for useless comments, unnecessary tests, and lazy any types.",
            "Do not allow random spaghetti growth in existing code.",
            "Clean up poor design. Do not accept code merely because it works.",
            "Prefer direct, boring, maintainable code over hacky or magical code.",
            "Run the cleanup review afterwards in a separate conversation.",
            "Enforce recurring rules with lint checks that report the exact file and line.",
        ],
        recommended=[
            "Related: general.quality covers small, typed, reviewable changes, and backend.typescript covers blanket any and ts-ignore.",
        ],
        anti_patterns=[
            "A comment that restates the next line.",
            "A test that exists only to raise a coverage number.",
            "An any type used to skip a type error.",
            "A working change that leaves tangled or magical code in place.",
        ],
        verification=[
            "A cleanup review of the finished diff, run after the change in a separate conversation.",
            "Lint output that names the file and line for each remaining slop pattern.",
        ],
        evidence=["The cleanup review notes and the lint output with file and line."],
        references=[
            "Inspired by Cursor deslop (https://skills.sh/cursor/plugins/deslop), thermo-nuclear code quality review (https://skills.sh/cursor/plugins/thermo-nuclear-code-quality-review), and Cloudflare oxlint-config (https://skills.sh/cloudflare/oxlint-config/migrate-oxlint-config).",
            "Source: YouTube video by The Coding Sloth, 4 December 2026, https://youtu.be/e4fd9cG3N2Q, titled AI Skills That ACTUALLY Stop The Slop. Figures and claims in the video are the creator's and are not verified here.",
        ],
    ),
    Policy(
        id="general.requirements-questions",
        family="general",
        summary="When a request is ambiguous or underspecified, interview the owner before building, with a recommended default on each question.",
        applies_when="Every task whose request is ambiguous or underspecified.",
        mandatory=[
            "When a request is ambiguous or underspecified, interview the owner before building.",
            "Provide a recommended default answer with each question.",
            "Surface edge cases or considerations the owner may not have thought of.",
        ],
        recommended=[
            "Let the owner accept a recommended default with a short yes, then record the answers before implementation starts.",
        ],
        anti_patterns=[
            "Guessing the missing requirements and shipping the guess.",
            "A question with no recommended default.",
            "Starting the build while open questions remain unanswered.",
        ],
        verification=[
            "The question list, each recommended default, and the owner's answers, recorded before the change.",
        ],
        evidence=["The interview notes with questions, recommended defaults, and answers."],
        references=[
            "Inspired by Matt Pocock's grill-me skill (https://skills.sh/mattpocock/skills/grill-me).",
            "Source: YouTube video by The Coding Sloth, 4 December 2026, https://youtu.be/e4fd9cG3N2Q, titled AI Skills That ACTUALLY Stop The Slop. Figures and claims in the video are the creator's and are not verified here.",
        ],
    ),
    Policy(
        id="general.verify-like-a-user",
        family="general",
        summary="An agent's done or tests-pass claim is not enough. Verify the app the way a real user would, and save proof.",
        applies_when="Every task that changes user-facing or runnable behavior.",
        mandatory=[
            "Do not accept an agent's done or tests pass claim alone.",
            "Maintain an app-specific verification procedure covering how to start the app, exercise it like a real user, and save verifiable proof after each change.",
        ],
        recommended=[
            "Related: general.testing records real check results and keeps failing checks visible.",
            "Create the app-specific verification procedure once, then reuse it after every change.",
        ],
        anti_patterns=[
            "A done claim with no saved proof.",
            "Tests pass used as the only evidence that the app works.",
            "A verification note that does not say how the app was started or exercised.",
        ],
        verification=[
            "Start the app with the recorded procedure, exercise the changed flow like a real user, and save the proof.",
        ],
        evidence=[
            "The app-specific verification procedure and the saved proof from the user-like pass.",
        ],
        references=[
            "Inspired by Lauren Tan's create-verification-skill (https://skills.sh/cursor/plugins/create-verification-skill).",
            "Source: YouTube video by The Coding Sloth, 4 December 2026, https://youtu.be/e4fd9cG3N2Q, titled AI Skills That ACTUALLY Stop The Slop. Figures and claims in the video are the creator's and are not verified here.",
        ],
    ),
)
