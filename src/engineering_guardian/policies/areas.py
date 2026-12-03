"""Group policy families into the three review areas plus general engineering.

This is a read only view. It does not change selection or any policy record.
"""

from collections.abc import Iterable

from engineering_guardian.policies.model import Policy

SECURITY = "security"
LEGAL = "legal"
UI = "ui"
ENGINEERING = "engineering"

AREA_ORDER = (SECURITY, LEGAL, UI, ENGINEERING)

_FAMILY_AREAS = {
    "security": SECURITY,
    "compliance": LEGAL,
    "privacy": LEGAL,
    "frontend": UI,
    "design": UI,
}

# Records whose family is not security but whose check is a security control.
_ID_AREAS = {
    "backend.race-and-toctou": SECURITY,
    "infrastructure.public-object-storage": SECURITY,
    "infrastructure.iam-least-privilege": SECURITY,
}


def policy_area(policy: Policy) -> str:
    """Return security, legal, ui, or engineering for one policy."""
    return _ID_AREAS.get(policy.id) or _FAMILY_AREAS.get(policy.family, ENGINEERING)


def group_by_area(policies: Iterable[Policy]) -> dict[str, list[str]]:
    """Return policy ids grouped by area, in AREA_ORDER, each list sorted."""
    grouped: dict[str, list[str]] = {area: [] for area in AREA_ORDER}
    for policy in policies:
        grouped[policy_area(policy)].append(policy.id)
    return {area: sorted(ids) for area, ids in grouped.items()}
