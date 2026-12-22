"""Policies added for reliability, evolution, architecture, design, and privacy."""

from engineering_guardian.models.enums import DataSensitivity
from engineering_guardian.policies.model import Policy
from engineering_guardian.policies.primitives import PRIMITIVES_RULE

POLICIES: tuple[Policy, ...] = (
    Policy(
        id="reliability.operations",
        family="reliability",
        summary="Runtime failures stay bounded for services that actually run as services.",
        applies_when="Kubernetes, an infrastructure task, or a declared reliability task.",
        deployments=["kubernetes"],
        categories=["infrastructure", "reliability"],
        selector_mode="any",
        mandatory=[
            "Set timeouts on outbound calls and do not retry an operation that is not idempotent.",
            "A Kubernetes workload has a readiness check that fails when it cannot serve.",
            "Shutdown stops accepting work and finishes or abandons in-flight requests on purpose.",
            "A message handler can run twice without corrupting state.",
            "A deployment has a rollback that has been tried, not only described.",
        ],
        recommended=[
            "Add a circuit breaker only after a dependency has failed in a way a timeout did not contain.",
            "Record a restore of any backup that this service is responsible for.",
        ],
        anti_patterns=[
            "A retry loop around a payment or other non-idempotent call.",
            "A cluster of circuit breakers added to a single-process tool.",
        ],
        verification=[
            "Failure-mode test for the dependency this change can lose.",
            "Readiness and rollback notes for a Kubernetes change.",
        ],
        evidence=["The test that simulates the failure, or NOT_RUN when it was not executed."],
        references=["The service's existing operational notes."],
    ),
    Policy(
        id="evolution.api",
        family="evolution",
        summary="A public contract changes in a way current clients survive.",
        applies_when="The task category is an API or migration change.",
        categories=["api", "migration"],
        mandatory=[
            "Compare the contract that already shipped with the contract being proposed.",
            "Removing a route, a required field, or a status code is a breaking change.",
            "Ship a compatibility window or a version bump, not a silent change of meaning.",
            "Name the rollback for the deployment, not only for the git commit.",
        ],
        recommended=["Add a response field as optional before any client depends on it."],
        anti_patterns=[
            "Renaming a JSON field in place.",
            "Returning 200 for a case that clients already treat as an error.",
        ],
        verification=["Contract tests for the previous and next shapes."],
        evidence=["The route diff and the consumer test output."],
        references=["The project's API versioning note, when it has one."],
    ),
    Policy(
        id="evolution.data",
        family="evolution",
        summary="A schema change keeps data that the product still needs.",
        applies_when="The task category is a migration.",
        categories=["migration"],
        mandatory=[
            "A drop, truncate, or rewrite has a backup and a rollback before it runs.",
            "Expand first when old and new code will run at the same time.",
            "An index change has a reason tied to a query, not to a guess.",
        ],
        recommended=["Keep the old column until the release that still reads it is gone."],
        anti_patterns=[
            "DROP COLUMN in the same release that still reads the column.",
            "A migration that cannot be retried after a partial failure.",
        ],
        verification=["Run the migration and the rollback on a copy of the data."],
        evidence=["Migration text, rollback text, and the result of the copy run."],
        references=["The database's migration tool documentation."],
    ),
    Policy(
        id="architecture.boundaries",
        family="architecture",
        summary="Module boundaries that the system already relies on stay enforceable.",
        applies_when="The task category is architecture.",
        categories=["architecture"],
        mandatory=[
            "Write the boundary as a check over imports, not as a paragraph in a README.",
            "Do not add a layer that no call path uses.",
            "UI code does not import a database implementation.",
            "Domain code does not import the HTTP framework when the project keeps that split.",
        ],
        recommended=["Prefer one rule that matches a real call path over a generic layer diagram."],
        anti_patterns=[
            "A new package whose only job is to re-export its neighbor.",
            "A rule copied from a large system onto a single-module tool.",
        ],
        verification=["An architecture fitness check over the submitted import edges."],
        evidence=["The rule id and the edges that were checked."],
        references=["The project's architecture note, when it has one."],
    ),
    Policy(
        id="architecture.structural-slop-review",
        family="architecture",
        summary="Find tangled code and over-fragmented tiny modules, then report the findings and plan the refactor with the owner before changing structure.",
        applies_when="The task category is architecture, or a review of a growing codebase.",
        categories=["architecture"],
        mandatory=[
            "Detect tangled code, where a change in one area leaks into another.",
            "Detect over-fragmented tiny modules, where understanding one thing means opening many files.",
            "Report findings before modifying code: the problem, the proposed fix, the before and after structure, and which fix to tackle first.",
            "Plan the refactor with the owner before changing the structure.",
        ],
        recommended=[
            "Related: architecture.boundaries keeps the module boundaries the system already relies on enforceable.",
        ],
        anti_patterns=[
            "Refactoring structure before the findings report is written.",
            "A change in one module that forces edits in unrelated modules.",
            "A feature split across so many tiny files that one behavior cannot be read in one place.",
        ],
        verification=[
            "A findings report with the problem, the proposed fix, the before and after structure, and the first fix to tackle.",
            "The owner's plan for the refactor, recorded before the structural change.",
        ],
        evidence=["The findings report and the refactor plan agreed with the owner."],
        references=[
            "Inspired by Matt Pocock's improve-codebase-architecture skill (https://skills.sh/mattpocock/skills/improve-codebase-architecture).",
            "Source: YouTube video by The Coding Sloth, 4 December 2026, https://youtu.be/e4fd9cG3N2Q, titled AI Skills That ACTUALLY Stop The Slop. Figures and claims in the video are the creator's and are not verified here.",
        ],
    ),
    Policy(
        id="frontend.design",
        family="frontend",
        summary="Visual decisions follow the product, the audience, and evidence from a browser.",
        applies_when="A web, frontend, or React task.",
        application_types=["web", "frontend"],
        frameworks=["react"],
        categories=["ui"],
        selector_mode="any",
        mandatory=[
            "State the product, the audience, and the primary journey before restyling a screen.",
            "Reuse the existing design system. Do not invent a parallel set of cards, gradients, or type sizes.",
            "Show empty, loading, and error states when the screen depends on data.",
            "A visual claim requires browser evidence captured by the coding agent.",
        ],
        recommended=[
            "Compare the change with a supplied screenshot before inventing a new layout.",
            PRIMITIVES_RULE,
        ],
        anti_patterns=[
            "A generic dashboard layout used for a flow that is not a dashboard.",
            "Decorative motion that the journey does not need.",
            "A text-only policy engine claiming it verified the pixels.",
        ],
        verification=[
            "Browser pass at the viewports the layout change affects, plus an accessibility check.",
        ],
        evidence=["Screenshot references and the checklist rows that cite them."],
        references=["The product's design system, when one was declared."],
    ),
    Policy(
        id="privacy.transmission",
        family="privacy",
        summary="A remote review receives the fields it needs and not the rest of the repository.",
        applies_when="The project holds confidential or regulated data.",
        min_sensitivity=DataSensitivity.CONFIDENTIAL,
        mandatory=[
            "Send paths, diffs, and redacted results. Do not upload the repository by default.",
            "Do not send .env files, private keys, tokens, or customer records.",
            "Use a local review path when the data is regulated.",
            "Do not log source bodies.",
        ],
        recommended=["Prefer a stack summary and a diff over a full file when the diff is enough."],
        anti_patterns=[
            "Pasting a production dump into a prompt to reproduce a bug.",
            "A debug log that includes the request body.",
        ],
        verification=["A disclosure of the fields that would be transmitted, before the upload."],
        evidence=["The disclosure result, with secrets absent from the text."],
        references=["The project's data classification, when it has one."],
    ),
    Policy(
        id="reliability.model-grounding",
        family="reliability",
        summary="Model text is not a verified fact until it is grounded or labeled as unverified.",
        applies_when="Apps that show model output to a person or pass it to another system.",
        application_types=["api", "service", "web", "mcp", "agent", "rag"],
        mandatory=[
            "Detect claims that are presented as facts and check them against retrieved or supplied sources.",
            "Cap unsupported answers: in a high-impact flow, block or refuse a claim that has no source instead of letting it through.",
            "Label unverified model text as unverified. Do not upgrade it to a passing check, a price, or an authorization.",
            "Log the decision with a redacted claim id, whether a source was found, and the action taken. Alert when ungrounded answers spike.",
        ],
        recommended=[
            "Quote or link the source the answer used, and say when the corpus has no match.",
        ],
        anti_patterns=[
            "A chatbot sentence treated as an audit result.",
            "A high-stakes answer with no retrieval and no refusal path.",
        ],
        verification=[
            "A test where the corpus has no support and the app refuses or labels the answer.",
        ],
        evidence=["The grounding rule, the refusal or label test, and a redacted log sample."],
        references=[
            "OWASP LLM Top 10 2025, Misinformation",
        ],
    ),
)
