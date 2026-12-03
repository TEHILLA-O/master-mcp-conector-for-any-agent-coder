"""Bundled shared skills."""

from engineering_guardian.models.contracts import SuggestSkillsRequest
from engineering_guardian.skills.library_catalog import CATALOG, library_root, suggest_skills


def test_every_bundled_skill_has_its_files() -> None:
    root = library_root()
    for entry in CATALOG:
        assert (root / entry.name / "SKILL.md").is_file()


def test_ui_task_gets_unslop_and_full_detail_returns_text() -> None:
    result = suggest_skills(
        SuggestSkillsRequest(
            task_description="Redesign the landing page, it looks AI generated",
            skill_name="heydamir-unslop",
            detail="full",
        )
    )
    assert [skill.name for skill in result.skills] == ["heydamir-unslop"]
    assert result.skills[0].content is not None
    assert "Unslop" in result.skills[0].content


def test_summary_detail_omits_skill_text() -> None:
    result = suggest_skills(SuggestSkillsRequest(task_description="Polish the dashboard UI"))
    assert result.skills
    assert all(skill.content is None for skill in result.skills)
    assert "heydamir-unslop" in result.available
