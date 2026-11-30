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
        family="testing",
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
        family="api",
        summary="API contracts are explicit, validated, and safe under malformed input.",
        applies_when="HTTP or RPC services, including MCP tools.",
        application_types=["api", "service", "web", "mcp"],
        mandatory=[
            "Validate inputs and outputs at the boundary with a schema.",
            "Bound request body size, list length, and string length.",
            "Return a stable error shape that does not include secrets, queries, or stack traces.",
            "Define timeouts for every outbound call and do not retry non-idempotent operations blindly.",
            "Document authentication and the authorization decision for each operation.",
        ],
        recommended=[
            "Paginate collection endpoints and make the limit explicit.",
            "Version a public contract when a field changes meaning.",
        ],
        anti_patterns=[
            "Accepting an untyped dictionary and trusting its keys.",
            "Using a 200 response to carry an error.",
        ],
        verification=[
            "Contract tests for valid input, rejected input, and the unauthenticated call.",
        ],
        evidence=["Contract test output and an example of the error body with secrets removed."],
        references=[
            "OWASP ASVS V5 Validation, Sanitization and Encoding",
            "OWASP ASVS V13 API and Web Service",
        ],
    ),
)
