"""Stack-aware verification plans. Commands are instructions for the coding agent."""

from engineering_guardian.models.contracts import PlannedCheck
from engineering_guardian.models.enums import DataSensitivity, RiskLevel
from engineering_guardian.policies.model import normalize_many, normalize_token
from engineering_guardian.verification.catalog import efficiency_notes, selected_tools
from engineering_guardian.verification.gates import GATES, GateQuery, gate_query_from_parts


def _check(name: str, purpose: str, procedure: str, gate_id: str) -> PlannedCheck:
    return PlannedCheck(
        name=name,
        purpose=purpose,
        procedure=procedure,
        evidence_required=(
            "Record check_name, status, environment, evidence_ref, and failure details. "
            "Use NOT_RUN when the command was not executed. Do not invent output."
        ),
        gate_id=gate_id,
    )


def plan_checks(
    *,
    languages: list[str],
    frameworks: list[str],
    application_type: str,
    deployment: str,
    category: str,
    risk: RiskLevel,
    sensitivity: DataSensitivity,
    changed_areas: list[str],
) -> tuple[list[PlannedCheck], list[str]]:
    query: GateQuery = gate_query_from_parts(
        risk=risk,
        category=category,
        languages=languages,
        frameworks=frameworks,
        application_type=application_type,
        sensitivity=sensitivity,
    )
    language_set = normalize_many(languages)
    framework_set = normalize_many(frameworks)
    deployment_set = normalize_many(deployment.replace(",", " ").split())
    checks: list[PlannedCheck] = [
        _check(
            "functionality",
            "Show the requested behavior works.",
            "Exercise the changed behavior, including one invalid input and one denied caller when access control is involved.",
            "required_functionality",
        )
    ]
    notes = [
        "Guardian does not run these commands. The coding agent runs them locally and submits the output.",
        "A higher risk level adds gates. It does not make a missing run into a pass.",
    ]
    if changed_areas:
        notes.append("Changed areas named by the caller: " + ", ".join(changed_areas))

    if "python" in language_set or "fastapi" in framework_set:
        if "fastapi" in framework_set:
            pytest_procedure = "Run pytest for the changed routes, including a valid call, a rejected body, and a missing credential."
        else:
            pytest_procedure = (
                "Run pytest for the affected tests, then the suite if the risk is HIGH or CRITICAL."
            )
        checks.append(
            _check(
                "pytest",
                "Run the Python tests that cover the change.",
                pytest_procedure,
                "correctness_tests",
            )
        )
        checks.append(
            _check(
                "ruff",
                "Lint the Python change.",
                "Run ruff check on the changed package.",
                "linting",
            )
        )
        if "python" in language_set:
            checks.append(
                _check(
                    "mypy",
                    "Type-check the Python package.",
                    "Run mypy or pyright with the project configuration.",
                    "type_checking",
                )
            )
    if "typescript" in language_set or "javascript" in language_set or "react" in framework_set:
        checks.append(
            _check(
                "unit_tests",
                "Run the JavaScript or TypeScript tests for the change.",
                "Run the project test command (vitest, jest, or the documented npm script) for the changed unit.",
                "correctness_tests",
            )
        )
        checks.append(
            _check(
                "eslint", "Lint the frontend change.", "Run the project lint command.", "linting"
            )
        )
    if "typescript" in language_set:
        checks.append(
            _check(
                "tsc", "Type-check the TypeScript project.", "Run tsc --noEmit.", "type_checking"
            )
        )
    security = next(spec for spec in GATES if spec.gate_id == "security_requirements")
    if security.applicable(query) and normalize_token(category) != "documentation":
        checks.append(
            _check(
                "security_review",
                "Check the security items that apply to this stack.",
                "Run guardian_review_security on the diff and the project's dependency audit. Record both.",
                "security_requirements",
            )
        )
    if (
        "react" in framework_set
        or application_type in {"web", "frontend"}
        or normalize_token(category) == "ui"
    ):
        checks.append(
            _check(
                "playwright",
                "Exercise the changed UI in a browser.",
                "Open the view at 375, 768, 1280, and 1440 widths, complete the main interaction, and capture screenshots.",
                "regression_checks",
            )
        )
        checks.append(
            _check(
                "axe",
                "Check WCAG 2.2 AA issues the scanner can see.",
                "Run an accessibility checker on the changed view and keep the rule results.",
                "accessibility",
            )
        )
    if "kubernetes" in framework_set or "kubernetes" in deployment_set:
        checks.append(
            _check(
                "manifest_review",
                "Check workload limits, probes, and privilege.",
                "Review the manifest for resources, probes, and securityContext. A schema dry-run is useful supporting evidence.",
                "security_requirements",
            )
        )
    if "docker" in framework_set or "docker" in deployment_set or "railway" in deployment_set:
        checks.append(
            _check(
                "docker_build",
                "Build the image that will be deployed.",
                "Build the Dockerfile and confirm the process user is not root.",
                "build_validation",
            )
        )
    if query.category == "performance" or risk in {RiskLevel.HIGH, RiskLevel.CRITICAL}:
        checks.append(
            _check(
                "performance",
                "Measure the metric this change claims to affect.",
                "Record a baseline and a repeat measurement in the same environment. Do not estimate the number.",
                "performance_budget",
            )
        )
    checks.append(
        _check(
            "code_review",
            "Review the files that actually changed.",
            "Call guardian_review_changes with the diff. Fix confirmed high and critical findings, then review again.",
            "changed_file_review",
        )
    )
    if query.category in {"security", "mcp"} or risk is RiskLevel.CRITICAL:
        checks.append(
            _check(
                "vulnerability_diff",
                "Show whether the change adds a high or critical scanner finding.",
                "Run a scanner that is already installed and compare it with the base revision. "
                "If none is installed, submit NOT_RUN. Do not invent a clean scan.",
                "no_new_critical_vulnerabilities",
            )
        )
    if risk in {RiskLevel.HIGH, RiskLevel.CRITICAL} and not any(
        item.gate_id == "build_validation" for item in checks
    ):
        checks.append(
            _check(
                "build",
                "Produce the artifact the project ships.",
                "Run the project's build command.",
                "build_validation",
            )
        )
    # Preserve order while dropping duplicate check names.
    unique: list[PlannedCheck] = []
    seen: set[str] = set()
    for item in checks:
        if item.name in seen:
            continue
        seen.add(item.name)
        unique.append(item)
    tools = selected_tools(language_set, framework_set, deployment_set)
    if tools:
        notes.append(
            "Use these tools only when they are already installed: "
            + ", ".join(tools)
            + ". A missing tool is NOT_RUN, not a pass, and this plan does not install one."
        )
    notes.extend(efficiency_notes())
    return unique, notes
