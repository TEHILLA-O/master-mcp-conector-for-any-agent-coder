"""Skill router scoring, caps, and fallbacks."""

import pytest

from engineering_guardian.models.contracts import RouteSkillsRequest
from engineering_guardian.orchestration.service import GuardianService
from engineering_guardian.skills.router import clamp_limit, route_catalog, route_skills


def _ids(task: str, **hints: object) -> list[str]:
    payload: dict[str, object] = {"task": task, **hints}
    result = route_skills(RouteSkillsRequest.model_validate(payload))
    return [match.id for match in result.matches]


def test_catalog_covers_bundled_skills_and_policy_groups() -> None:
    ids = {target.id for target in route_catalog()}
    assert {"heydamir-unslop", "emil-design-eng", "creative-design", "psychological-design"} <= ids
    assert {"policy.security", "policy.architecture", "policy.testing", "policy.backend"} <= ids


@pytest.mark.parametrize(
    ("task", "expected"),
    [
        ("Redesign the landing page, it looks AI generated", "heydamir-unslop"),
        ("Fix tooltip timing, easing, and reduced motion on the popover", "emil-design-eng"),
        ("Create a hero image with stronger art direction, not a stock graphic", "creative-design"),
        ("Rewrite the product copy and headline so the CTA is honest", "psychological-design"),
        ("Review the login form for SQL injection and SSRF", "policy.security"),
        (
            "Enforce the module boundary so UI code does not import the database",
            "policy.architecture",
        ),
        ("Add pytest coverage and a regression test for the failure path", "policy.testing"),
        ("Add a FastAPI route and a Pydantic request model", "policy.backend"),
        ("Add alt text and keyboard support to the React component", "policy.frontend"),
        ("The dashboard is slow; measure latency and query count", "policy.performance"),
        ("Harden the Dockerfile and Kubernetes manifest", "policy.infrastructure"),
        ("Treat MCP tool arguments as untrusted data", "policy.mcp"),
        ("Add a privacy policy and consent before collecting personal data", "policy.compliance"),
    ],
)
def test_diverse_tasks_route_to_the_matching_skill(task: str, expected: str) -> None:
    matches = _ids(task)
    assert expected in matches
    assert 1 <= len(matches) <= 3


def test_file_path_and_stage_hints_help_testing_route() -> None:
    matches = _ids(
        "Cover the failure path",
        file_paths=["tests/test_login.py"],
        stage="verify",
        stack="python pytest",
    )
    assert "policy.testing" in matches


def test_limit_is_clamped_and_never_dumps_the_library() -> None:
    assert clamp_limit(0) == 1
    assert clamp_limit(99) == 3
    result = route_skills(
        RouteSkillsRequest(
            task="Polish the React dashboard UI, animation, copy, and hero image",
            limit=50,
        )
    )
    assert result.limit == 3
    assert len(result.matches) <= 3
    assert len(result.matches) < len(route_catalog())
    one = route_skills(RouteSkillsRequest(task="Review SSRF on the image proxy", limit=1))
    assert one.limit == 1
    assert len(one.matches) == 1


def test_empty_and_irrelevant_tasks_return_fallback_not_junk() -> None:
    empty = route_skills(RouteSkillsRequest(task="   "))
    assert empty.matches == []
    assert empty.matched is False
    assert empty.fallback is not None
    assert "Do not load the full skill or policy library" in empty.fallback

    junk = route_skills(RouteSkillsRequest(task="xyzzy plugh frobnicate the quux"))
    assert junk.matches == []
    assert junk.matched is False
    assert junk.fallback is not None

    vague = route_skills(RouteSkillsRequest(task="Please update the project"))
    assert vague.matches == []
    assert vague.matched is False


def test_router_is_deterministic_and_returns_compact_load_hints() -> None:
    request = RouteSkillsRequest(
        task="Polish the landing page so it stops looking AI generated",
        stack="react typescript",
        file_paths=["src/pages/Landing.tsx"],
        stage="implement",
    )
    first = route_skills(request)
    second = route_skills(request)
    assert first.model_dump() == second.model_dump()
    assert first.matched is True
    assert first.matches[0].id == "heydamir-unslop"
    match = first.matches[0]
    assert match.score >= 7
    assert match.reasons
    assert match.when_to_use
    assert match.load.tool == "guardian_suggest_skills"
    assert match.load.arguments["skill_name"] == "heydamir-unslop"
    assert "detail=full" in match.load.instruction
    dumped = first.model_dump()
    assert "content" not in dumped
    assert "available" not in dumped
    assert all(len(item.related_policies) <= 4 for item in first.matches)


def test_security_match_points_at_the_specific_policy_id() -> None:
    result = route_skills(RouteSkillsRequest(task="Block SSRF on the image fetch proxy"))
    security = next(match for match in result.matches if match.id == "policy.security")
    assert "security.ssrf" in security.related_policies
    assert security.load.tool == "guardian_get_standards"
    assert security.kind == "policy_group"


def test_service_route_skills_matches_the_module() -> None:
    request = RouteSkillsRequest(task="Add unit tests for the FastAPI route")
    assert GuardianService().route_skills(request).matches == route_skills(request).matches


def test_postgresql_alone_does_not_route_as_sql_injection() -> None:
    matches = _ids("Connect the service to PostgreSQL")
    assert "policy.security" not in matches
