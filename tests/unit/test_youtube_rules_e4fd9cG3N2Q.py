"""Anti-slop checks from The Coding Sloth YouTube video e4fd9cG3N2Q."""

from engineering_guardian.policies.governance import describe
from engineering_guardian.policies.registry import PolicyRegistry
from engineering_guardian.policies.version import POLICY_VERSION

VIDEO = "https://youtu.be/e4fd9cG3N2Q"

NEW_IDS = (
    "general.code-slop-cleanup",
    "architecture.structural-slop-review",
    "general.requirements-questions",
    "general.verify-like-a-user",
    "frontend.ui-slop-workflow",
)


def _by_id() -> dict:
    return {policy.id: policy for policy in PolicyRegistry.load()}


def _text(policy_id: str) -> str:
    policy = _by_id()[policy_id]
    return " ".join(
        [policy.summary, *policy.mandatory, *policy.recommended, *policy.anti_patterns]
    ).casefold()


def test_catalog_version_and_count() -> None:
    assert POLICY_VERSION == "2026.12.10"
    assert len(PolicyRegistry.load()) == 160


def test_new_records_cite_the_video() -> None:
    policies = _by_id()
    for policy_id in NEW_IDS:
        assert policy_id in policies, policy_id
        assert any(VIDEO in ref for ref in policies[policy_id].references), policy_id


def test_code_slop_cleanup_covers_the_review_rules() -> None:
    text = _text("general.code-slop-cleanup")
    assert "useless comments" in text
    assert "unnecessary tests" in text
    assert "any types" in text
    assert "spaghetti" in text
    assert "merely because it works" in text
    assert "boring" in text
    assert "separate conversation" in text
    assert "exact file and line" in text
    related = " ".join(_by_id()["general.code-slop-cleanup"].recommended)
    assert "general.quality" in related
    assert "backend.typescript" in related


def test_structural_slop_review_reports_before_changing_code() -> None:
    text = _text("architecture.structural-slop-review")
    assert "tangled" in text
    assert "over-fragmented" in text
    assert "before modifying code" in text
    assert "before and after" in text
    assert "which fix to tackle first" in text
    related = " ".join(_by_id()["architecture.structural-slop-review"].recommended)
    assert "architecture.boundaries" in related


def test_requirements_questions_interview_the_owner() -> None:
    text = _text("general.requirements-questions")
    assert "ambiguous" in text
    assert "interview the owner" in text
    assert "recommended default" in text
    assert "edge cases" in text


def test_verify_like_a_user_rejects_a_done_claim_alone() -> None:
    text = _text("general.verify-like-a-user")
    assert "done" in text
    assert "tests pass" in text
    assert "like a real user" in text
    assert "verifiable proof" in text
    related = " ".join(_by_id()["general.verify-like-a-user"].recommended)
    assert "general.testing" in related


def test_ui_slop_workflow_follows_the_three_step_order() -> None:
    text = _text("frontend.ui-slop-workflow")
    assert "design direction" in text
    assert "purple gradients" in text
    assert "default fonts" in text
    assert "accessibility" in text
    assert "purposeful animations" in text
    related = " ".join(_by_id()["frontend.ui-slop-workflow"].recommended)
    assert "frontend.visual-craft-and-antipatterns" in related
    assert "frontend.design-engineering" in related
    assert "general.bundled-skills" in related
    assert describe("frontend.ui-slop-workflow").severity == "RECOMMENDED"
