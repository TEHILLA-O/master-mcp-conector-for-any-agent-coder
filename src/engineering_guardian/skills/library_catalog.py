"""Bundled copies of shared skills that Guardian recommends for a task.

The files under ``skills/library`` are verbatim copies. Guardian reads them and
returns their text. It does not execute the scripts that ship with a skill.
"""

from dataclasses import dataclass
from importlib import resources
from pathlib import Path

from engineering_guardian.models.contracts import (
    BundledSkill,
    SuggestSkillsRequest,
    SuggestSkillsResult,
)
from engineering_guardian.models.enums import DetailLevel

_LIBRARY = Path(__file__).resolve().parent / "library"
_MAX_CONTENT = 200_000


@dataclass(frozen=True)
class SkillEntry:
    name: str
    title: str
    area: str
    invoke_when: str
    related_policies: tuple[str, ...]
    keywords: tuple[str, ...]
    license: str
    source: str


CATALOG: tuple[SkillEntry, ...] = (
    SkillEntry(
        name="heydamir-unslop",
        title="Heydamir unslop",
        area="ui",
        invoke_when=(
            "A UI, landing page, or dashboard looks AI generated or is flagged by "
            "frontend.visual-craft-and-antipatterns. Use it to find a direction from the product, "
            "then fix spacing, colour, icons, copy, type, layout, details, visuals, and motion."
        ),
        related_policies=(
            "frontend.visual-craft-and-antipatterns",
            "frontend.design",
            "frontend.ui",
        ),
        keywords=(
            "unslop",
            "ai look",
            "ai generated",
            "ai-looking",
            "redesign",
            "polish",
            "landing",
            "dashboard",
            "ui",
            "visual design",
            "purple gradient",
            "glow",
        ),
        license="CC BY 4.0 (Damir Sokolovsky, https://heydamir.design/unslop). Licence file included.",
        source="Shared skills library, heydamir-unslop, copied 3 December 2026.",
    ),
    SkillEntry(
        name="emil-design-eng",
        title="Emil Kowalski design engineering",
        area="ui",
        invoke_when=(
            "A UI task touches motion, interaction, or polish: press and hover states, popover "
            "origin, tooltip timing, easing, duration, or reduced motion. These rules are also "
            "encoded in frontend.design-engineering."
        ),
        related_policies=("frontend.design-engineering", "frontend.ui"),
        keywords=(
            "animation",
            "motion",
            "transition",
            "easing",
            "hover",
            "press",
            "popover",
            "tooltip",
            "interaction",
            "polish",
            "micro",
        ),
        license="MIT (Emil Kowalski, https://github.com/emilkowalski/skills).",
        source="Shared skills library, emil-design-eng, copied 3 December 2026.",
    ),
    SkillEntry(
        name="creative-design",
        title="Creative design",
        area="ui",
        invoke_when=(
            "A task creates or reviews visuals, hero images, image prompts, brand mood, or creative "
            "direction, and the result should not look like a flat stock graphic."
        ),
        related_policies=("frontend.visual-craft-and-antipatterns", "frontend.design"),
        keywords=(
            "image",
            "hero",
            "visual",
            "illustration",
            "brand",
            "creative",
            "art direction",
            "mood",
        ),
        license="Shared library skill, no separate licence file.",
        source="Shared skills library, creative-design, copied 3 December 2026.",
    ),
    SkillEntry(
        name="psychological-design",
        title="Psychological design",
        area="copy",
        invoke_when=(
            "A task writes or reviews product copy, headlines, or offers. Use it to keep copy clear "
            "and honest, and to remove hype words, fake social proof, and over explaining."
        ),
        related_policies=(
            "frontend.visual-craft-and-antipatterns",
            "compliance.authentic-testimonials",
        ),
        keywords=(
            "copy",
            "headline",
            "messaging",
            "persuasion",
            "hype",
            "cta",
            "offer",
            "trust",
        ),
        license="Shared library skill, no separate licence file.",
        source="Shared skills library, psychological-design, copied 3 December 2026.",
    ),
)

NOT_COPIED: tuple[str, ...] = (
    "bot-network-orchestration: routing work between bots, not an engineering quality check.",
    "lead-qualification, specific-outreach-draft, media-engagement, storytelling, presence-storytelling: outreach and content writing.",
    "uk-commercial-pain-signal-scan, uk-paid-demand-scan: market and demand scanning.",
)

LIMITATIONS: tuple[str, ...] = (
    "Guardian returns skill text and guidance. It does not run a skill or its scripts.",
    "No shared skill covers security or legal checks. Those stay in the security and compliance policies.",
    "A skill does not override a Guardian policy. Where they differ, the policy is the check.",
)


def _files(name: str) -> list[str]:
    root = _LIBRARY / name
    return sorted(str(path.relative_to(root)) for path in root.rglob("*") if path.is_file())


def _read(name: str) -> str:
    root = _LIBRARY / name
    parts: list[str] = []
    size = 0
    for relative in _files(name):
        path = root / relative
        if path.suffix.lower() not in {".md", ".yaml", ".yml", ".txt"} and path.name != "LICENSE":
            continue
        text = path.read_text(encoding="utf-8")
        block = f"===== {name}/{relative} =====\n{text}"
        size += len(block)
        if size > _MAX_CONTENT:
            parts.append(f"===== {name}/{relative} omitted: content limit reached =====")
            break
        parts.append(block)
    return "\n\n".join(parts)


def _score(entry: SkillEntry, text: str) -> int:
    return sum(1 for keyword in entry.keywords if keyword in text)


def suggest_skills(request: SuggestSkillsRequest) -> SuggestSkillsResult:
    text = " ".join([request.task_description, request.category]).casefold()
    scored = [(entry, _score(entry, text)) for entry in CATALOG]
    matched = [entry for entry, score in scored if score > 0]
    if request.skill_name:
        wanted = request.skill_name.strip().casefold()
        matched = [entry for entry in CATALOG if entry.name == wanted]
    skills = [
        BundledSkill(
            name=entry.name,
            title=entry.title,
            area=entry.area,
            invoke_when=entry.invoke_when,
            related_policies=list(entry.related_policies),
            license=entry.license,
            source=entry.source,
            files=_files(entry.name),
            content=_read(entry.name) if request.detail is DetailLevel.FULL else None,
        )
        for entry in matched
    ]
    return SuggestSkillsResult(
        skills=skills,
        available=[entry.name for entry in CATALOG],
        not_copied=list(NOT_COPIED),
        limitations=list(LIMITATIONS),
    )


def library_root() -> Path:
    """Return the bundled library directory, also when installed as a package."""
    if _LIBRARY.is_dir():
        return _LIBRARY
    return Path(str(resources.files("engineering_guardian.skills"))) / "library"
