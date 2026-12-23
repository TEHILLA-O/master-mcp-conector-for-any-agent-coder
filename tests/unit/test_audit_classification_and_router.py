"""Classifier and router cases from the catalog 2026.12.9 audit."""

import pytest
from tests.conftest import profile

from engineering_guardian.models.contracts import RouteSkillsRequest, TaskContext
from engineering_guardian.models.enums import ApplicationType
from engineering_guardian.orchestration.classify import classify_task
from engineering_guardian.orchestration.service import GuardianService
from engineering_guardian.skills.router import route_skills

_WEB = profile(languages=["typescript"], frameworks=["react"], application_type=ApplicationType.WEB)
_API = profile()


def _ids(task: str) -> list[str]:
    result = route_skills(RouteSkillsRequest(task=task))
    return [match.id for match in result.matches]


@pytest.mark.parametrize(
    ("description", "project", "expected"),
    [
        ("Ask the secretary to file the notes.", _API, "feature"),
        ("Update the database schema layout for orders.", _API, "migration"),
        ("Add login.", _API, "security"),
        ("Add auth to the API.", _API, "security"),
        ("Rotate the API token.", _API, "security"),
        ("Add a CSP header.", _WEB, "security"),
        ("Publish a privacy policy before collecting personal data.", _WEB, "compliance"),
        ("Add a cookie banner and consent copy.", _WEB, "compliance"),
        ("Show checkout terms before purchase.", _WEB, "compliance"),
        ("Self-host fonts instead of Google Fonts.", _WEB, "compliance"),
        ("Strip GPS metadata from uploaded photos.", _WEB, "compliance"),
        ("Set a spend cap on the image API.", _API, "infrastructure"),
        ("Add a REST API endpoint for invoices.", _API, "api"),
        ("Keep the module boundary between UI and persistence.", _API, "architecture"),
        ("Add a retry and timeout around the payment client.", _API, "reliability"),
        ("Add a request model to the FastAPI route.", _API, "feature"),
        ("Add an index to the PostgreSQL orders table.", _API, "feature"),
    ],
)
def test_classifier_audit_cases(description: str, project, expected: str) -> None:
    assert classify_task(description, project) == expected


@pytest.mark.parametrize(
    ("task", "expected"),
    [
        ("Stop prototype pollution in the deep merge helper", "policy.security"),
        ("Add a spend cap to the image generation bill", "policy.infrastructure"),
        ("Strip GPS and EXIF from uploaded photos", "policy.compliance"),
        ("Self-host fonts and drop the Google Fonts CDN", "policy.compliance"),
        ("Add GraphQL query depth limits", "policy.security"),
        ("Fix the race condition on coupon redeem", "policy.security"),
        ("Stop using Math.random for session tokens", "policy.security"),
        ("Turn off production source maps", "policy.security"),
        ("Tighten Terraform IAM to least privilege", "policy.infrastructure"),
        ("Harden the CI pipeline and GitHub Actions workflow", "policy.security"),
        ("Block open redirects on the login return URL", "policy.security"),
        ("Verify webhook signatures before applying the event", "policy.security"),
        ("Add login to the account page", "policy.security"),
        ("Rotate the API token", "policy.security"),
        ("Add a CSP header", "policy.security"),
    ],
)
def test_router_audit_cases_do_not_fallback_or_misroute_to_testing(
    task: str, expected: str
) -> None:
    matches = _ids(task)
    assert matches, f"{task!r} fell back with no policy group"
    assert expected in matches
    assert "policy.testing" not in matches
    assert 1 <= len(matches) <= 3


def test_secretary_does_not_route_to_security() -> None:
    assert "policy.security" not in _ids("Ask the secretary to file the notes")


def test_chatbot_on_web_selects_chat_agent_and_rag_policies() -> None:
    started = GuardianService().start_task(
        TaskContext(
            description="Build a customer support chatbot",
            project=_WEB,
        )
    )
    ids = {item.id for item in started.applicable_policies}
    assert "security.prompt-injection" in ids
    assert "security.greeting-flood-protection" in ids
    assert "security.agent-call-loop-protection" in ids
    assert "backend.rag-reindex-loop-protection" in ids


def test_plain_react_feature_is_not_flooded_with_compliance_policies() -> None:
    started = GuardianService().start_task(
        TaskContext(description="Add a button to the React dashboard", project=_WEB)
    )
    ids = [item.id for item in started.applicable_policies]
    compliance = [item for item in ids if item.startswith("compliance.")]
    assert started.task_category == "ui"
    assert compliance == []
    assert len(ids) < 118


def test_privacy_task_selects_compliance_policies() -> None:
    started = GuardianService().start_task(
        TaskContext(
            description="Add a privacy policy and cookie consent before checkout",
            project=_WEB,
        )
    )
    ids = {item.id for item in started.applicable_policies}
    assert started.task_category == "compliance"
    assert "compliance.privacy-policy-present" in ids
    assert "compliance.cookie-consent" in ids
