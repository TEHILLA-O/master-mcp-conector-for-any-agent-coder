"""Turn a classified task and its policies into a bounded plan."""

from engineering_guardian.models.contracts import (
    Alternative,
    Phase,
    PolicyReference,
    SuggestedAction,
)
from engineering_guardian.models.enums import RiskLevel
from engineering_guardian.policies.model import Policy

PHASES: tuple[Phase, ...] = (
    Phase(
        name="DISCOVER",
        objective="Confirm the task, the constraints, and which behavior is in scope.",
        exit_criteria="Unknown facts are listed as assumptions. Guardian has not been asked to open the repository.",
    ),
    Phase(
        name="PLAN",
        objective="Choose the smallest approach that satisfies the selected policies.",
        exit_criteria="guardian_plan_implementation has been reviewed before code is edited.",
    ),
    Phase(
        name="IMPLEMENT",
        objective="The coding agent edits the repository with the user's existing permissions.",
        exit_criteria="A diff of the files that were actually changed is available.",
    ),
    Phase(
        name="VERIFY",
        objective="Run the planned checks and keep their real output.",
        exit_criteria="Each required check has a status, an environment, and an output reference, or is explicitly NOT_RUN.",
    ),
    Phase(
        name="REVIEW",
        objective="Submit the diff and the check output to the review tools.",
        exit_criteria="Findings cite a submitted file and line, or the review says the evidence was absent.",
    ),
    Phase(
        name="FIX",
        objective="Fix confirmed findings, critical and high severity first.",
        exit_criteria="At most 3 fix cycles. A repeated failure is reported as a blocker instead of another speculative edit.",
    ),
    Phase(
        name="REVERIFY",
        objective="Re-run the checks the fix could affect.",
        exit_criteria="New evidence replaces the earlier result for those checks.",
    ),
    Phase(
        name="COMPLETE",
        objective="Call guardian_complete_task with the evidence. The summary is not evidence.",
        exit_criteria="Readiness is VERIFIED, or the remaining blockers are stated.",
    ),
)


def references_for(policies: list[Policy]) -> list[PolicyReference]:
    return [
        PolicyReference(
            id=policy.id, family=policy.family, version=policy.version, summary=policy.summary
        )
        for policy in policies
    ]


def constraints_from(policies: list[Policy], limit: int = 12) -> list[str]:
    items: list[str] = []
    for policy in policies:
        if policy.family in {"security", "performance", "frontend", "infrastructure"}:
            for rule in policy.mandatory[:2]:
                items.append(f"{policy.id}: {rule}")
                if len(items) >= limit:
                    return items
    return items


def failure_scenarios(category: str, policies: list[Policy]) -> list[str]:
    scenarios = {
        "security": "A check that only covers the happy path misses an injection or an authorization bypass.",
        "performance": "A change is called faster without a baseline, so a regression cannot be seen.",
        "ui": "The component compiles, but the layout fails at 375px or a control has no accessible name.",
        "infrastructure": "The workload starts and then gets killed because it has no memory limit or no probe.",
        "mcp": "Tool text is treated as an instruction, or a missing token still reaches the tool.",
        "workflow": "A skill is installed that contains a command nobody reviewed.",
    }
    selected = [
        scenarios.get(
            category, "The change interacts with nearby behavior that the new test does not cover."
        )
    ]
    for policy in policies:
        if policy.anti_patterns and policy.family in {
            "security",
            "performance",
            "frontend",
            "infrastructure",
        }:
            selected.append(f"{policy.id}: {policy.anti_patterns[0]}")
        if len(selected) >= 6:
            break
    return selected


def alternatives_for(category: str, risk: RiskLevel) -> list[Alternative]:
    smaller = Alternative(
        name="Smallest change in the current structure",
        tradeoffs="Less regression risk. It is the wrong choice only when the current structure cannot express the requirement safely.",
    )
    rewrite = Alternative(
        name="Rewrite the surrounding module",
        tradeoffs="Can remove a real obstacle. It also invalidates review of the original bug and should wait for its own task.",
    )
    flag = Alternative(
        name="Ship behind a flag",
        tradeoffs="Limits exposure when the risk is HIGH or CRITICAL. It adds a configuration path that must be tested in both states.",
    )
    if category == "ui":
        return [
            smaller,
            Alternative(
                name="Restyle with a new component set",
                tradeoffs="Useful when the product has no tokens. Harmful when it creates a second visual language on one screen.",
            ),
        ]
    if category == "performance":
        return [
            Alternative(
                name="Measure, then change the hottest measured site",
                tradeoffs="The only approach that can show an improvement. It takes a baseline run before the edit.",
            ),
            Alternative(
                name="Cache or rewrite first",
                tradeoffs="Can hide the bottleneck and add invalidation bugs. Use it after the measurement names the site.",
            ),
        ]
    if risk in {RiskLevel.HIGH, RiskLevel.CRITICAL}:
        return [smaller, flag, rewrite]
    return [smaller, rewrite]


def approach_for(category: str, stack: str) -> str:
    lead = {
        "security": "Close the confirmed weakness in the existing flow, then add the negative test that would have caught it.",
        "performance": "Name the metric, record a baseline, and change only the site the measurement points at.",
        "ui": (
            "Reuse the current visual language, implement the interaction, and verify it in a browser "
            "before calling it done. Follow the design-engineering rules for motion, and use an existing "
            "primitive where one fits."
        ),
        "infrastructure": "Change the manifest or image so the process has limits, probes, and a non-root identity.",
        "mcp": "Keep privileges in the transport and the schema. Do not add a tool that runs caller-supplied commands.",
        "workflow": "Write the repeated steps down only if they are stable, then review the skill before it is saved.",
        "testing": "Add the missing assertion against the behavior, and keep any currently failing check visible.",
        "bugfix": "Reproduce the failure with a test, then make the smallest change that turns that test green.",
        "refactor": "Preserve behavior. Land the structural change without mixing in a feature.",
        "documentation": "Update the document that users actually follow, and check that commands in it still match the project.",
        "feature": "Implement the behavior inside the current architecture and cover the success and failure paths.",
    }
    return f"{lead.get(category, lead['feature'])} Stack in scope: {stack}."


_CRAFT_CATEGORIES = {"ui", "feature", "bugfix", "refactor", "performance", "testing"}


def design_engineering_applies(category: str, policies: list[Policy]) -> bool:
    """UI tasks, and frontend work in categories that build or change the interface."""

    if category == "ui":
        return True
    if category not in _CRAFT_CATEGORIES:
        return False
    return any(policy.family == "frontend" for policy in policies)


def next_actions(category: str) -> tuple[str, list[SuggestedAction]]:
    if category == "workflow":
        action = "Call guardian_generate_skill if this workflow is stable and has been repeated. Do not install the result until it is reviewed."
        suggestions = [
            SuggestedAction(
                priority=1,
                action="guardian_generate_skill",
                rationale="The task describes a repeated workflow.",
            ),
            SuggestedAction(
                priority=2,
                action="guardian_get_standards",
                rationale="Confirm the policies the skill should enforce.",
            ),
        ]
        return action, suggestions
    action = "Call guardian_plan_implementation with the same task before editing code."
    suggestions = [
        SuggestedAction(
            priority=1,
            action="guardian_plan_implementation",
            rationale="Agree the approach and the failure cases first.",
        ),
        SuggestedAction(
            priority=2,
            action="guardian_get_standards",
            rationale="Pull the full text of a matched policy only if the summary is not enough.",
        ),
    ]
    if category in {"security", "mcp", "infrastructure"}:
        suggestions.append(
            SuggestedAction(
                priority=3,
                action="guardian_review_security",
                rationale="Submit the diff once it exists. Do not claim a control that the diff does not show.",
            )
        )
    elif category == "ui":
        suggestions.append(
            SuggestedAction(
                priority=3,
                action="guardian_review_ui",
                rationale=(
                    "After implementation, submit the diff. The result includes design-engineering rules "
                    "and a Before, After, and Why table for matches. Guardian cannot see the page."
                ),
            )
        )
    elif category == "performance":
        suggestions.append(
            SuggestedAction(
                priority=3,
                action="guardian_review_performance",
                rationale="Submit the baseline and the new measurement. A missing number stays unmeasured.",
            )
        )
    return action, suggestions
