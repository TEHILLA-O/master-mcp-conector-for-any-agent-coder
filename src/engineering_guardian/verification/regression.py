"""Compare two submitted check snapshots. This does not run the checks."""

from engineering_guardian.models.assurance import (
    CheckObservation,
    RegressionItem,
    RegressionReport,
)
from engineering_guardian.models.enums import CheckStatus, RegressionClass

LIMITATIONS = [
    "Classifications use only the two snapshots in the request.",
    "A missing check is UNDETERMINED, not proof that the behavior stayed the same.",
    "Guardian did not execute either snapshot.",
]


def compare_regression(
    before: list[CheckObservation],
    after: list[CheckObservation],
    before_revision: str,
    after_revision: str,
) -> RegressionReport:
    left = before_revision.strip()
    right = after_revision.strip()
    if not left or not right:
        return RegressionReport(
            items=[],
            status=CheckStatus.INCONCLUSIVE,
            summary="Both revisions are required. An empty revision is not a comparison.",
            limitations=LIMITATIONS,
        )
    if left == right:
        return RegressionReport(
            items=[],
            status=CheckStatus.INCONCLUSIVE,
            summary="Both snapshots name the same revision, so this is not a change comparison.",
            limitations=LIMITATIONS,
        )
    before_map = {item.name: item for item in before}
    after_map = {item.name: item for item in after}
    items: list[RegressionItem] = []
    stable = 0
    for name in sorted(set(before_map) | set(after_map)):
        earlier = before_map.get(name)
        later = after_map.get(name)
        classified = _classify(name, earlier, later)
        if classified is None:
            stable += 1
            continue
        classification, explanation = classified
        items.append(
            RegressionItem(name=name, classification=classification, explanation=explanation)
        )
    blocking = [
        item.name
        for item in items
        if item.classification in {RegressionClass.INTRODUCED, RegressionClass.REGRESSED}
    ]
    if blocking:
        status = CheckStatus.FAIL
        summary = "The later revision has a new or returning failure: " + ", ".join(blocking) + "."
    elif any(item.classification is RegressionClass.UNDETERMINED for item in items):
        status = CheckStatus.INCONCLUSIVE
        summary = "At least one check cannot be classified from the two snapshots."
    else:
        status = CheckStatus.PASS
        summary = (
            "No submitted check moved from pass to fail or appeared as a new failure. "
            f"{stable} check(s) stayed passing."
        )
    return RegressionReport(items=items, status=status, summary=summary, limitations=LIMITATIONS)


def _classify(
    name: str,
    earlier: CheckObservation | None,
    later: CheckObservation | None,
) -> tuple[RegressionClass, str] | None:
    if earlier is None or later is None:
        if later is not None and later.status is CheckStatus.FAIL:
            return (
                RegressionClass.INTRODUCED,
                f"{name} fails in the later snapshot and has no earlier result.",
            )
        return RegressionClass.UNDETERMINED, f"{name} is present on only one side."
    if earlier.status is CheckStatus.NOT_RUN or later.status is CheckStatus.NOT_RUN:
        return RegressionClass.UNDETERMINED, f"{name} was not run on one of the revisions."
    if earlier.status is CheckStatus.PASS and later.status is CheckStatus.FAIL:
        return (
            RegressionClass.REGRESSED,
            f"{name} passed on {earlier.revision or 'the earlier revision'} and now fails. "
            "This reverses a previously passing check.",
        )
    if earlier.status is CheckStatus.FAIL and later.status is CheckStatus.FAIL:
        return RegressionClass.PRE_EXISTING, f"{name} was already failing before this change."
    if earlier.status is CheckStatus.FAIL and later.status is CheckStatus.PASS:
        return RegressionClass.RESOLVED, f"{name} failed before and passes on the later revision."
    if earlier.status is CheckStatus.PASS and later.status is CheckStatus.PASS:
        return None
    return RegressionClass.UNDETERMINED, f"{name} has statuses that do not form a comparison."
