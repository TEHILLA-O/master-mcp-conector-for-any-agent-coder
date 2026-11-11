"""Compare submitted measurements with stated budgets and published field goals."""

from engineering_guardian.models.contracts import Measurement, MetricAssessment, PerformanceBudget
from engineering_guardian.models.enums import CheckStatus

# Field goals from web.dev. They are targets, not results Guardian measured.
_FIELD_GOALS: dict[str, tuple[float, str, str]] = {
    "lcp": (2.5, "s", "web.dev field goal, LCP <= 2.5s"),
    "inp": (200.0, "ms", "web.dev field goal, INP <= 200ms"),
    "cls": (0.1, "", "web.dev field goal, CLS <= 0.1"),
}

_UNIT_ALIASES = {
    "s": "s",
    "sec": "s",
    "second": "s",
    "seconds": "s",
    "ms": "ms",
    "millisecond": "ms",
    "milliseconds": "ms",
    "": "",
    "ratio": "",
    "score": "",
}


def _unit(value: str) -> str:
    return _UNIT_ALIASES.get(value.strip().casefold(), value.strip().casefold())


def _same_unit(left: str, right: str) -> bool:
    return _unit(left) == _unit(right)


def assess_measurements(
    measurements: list[Measurement],
    budgets: list[PerformanceBudget],
) -> list[MetricAssessment]:
    """Judge only numbers the caller supplied."""

    budgets_by_name = {budget.name.casefold(): budget for budget in budgets}
    assessments: list[MetricAssessment] = []
    for measurement in measurements:
        name = measurement.name.casefold()
        budget = budgets_by_name.get(name)
        goal = _FIELD_GOALS.get(name)
        target: str | None = None
        source: str | None = None
        status = CheckStatus.INCONCLUSIVE
        explanation = "The measurement was recorded. No budget was supplied for it."
        if budget is not None:
            if not _same_unit(measurement.unit, budget.unit):
                explanation = (
                    f"Supplied {measurement.value} {measurement.unit}, but the budget is in "
                    f"{budget.unit}. The units differ, so this is inconclusive."
                )
            elif measurement.value <= budget.max_value:
                status = CheckStatus.PASS
                target = f"<= {budget.max_value} {budget.unit}"
                source = "caller-supplied budget"
                explanation = (
                    f"Supplied value {measurement.value} {measurement.unit} is within the "
                    f"caller-supplied budget of {budget.max_value} {budget.unit}."
                )
            else:
                status = CheckStatus.FAIL
                target = f"<= {budget.max_value} {budget.unit}"
                source = "caller-supplied budget"
                explanation = (
                    f"Supplied value {measurement.value} {measurement.unit} exceeds the "
                    f"caller-supplied budget of {budget.max_value} {budget.unit}."
                )
        elif goal is not None:
            limit, unit, label = goal
            if not _same_unit(measurement.unit, unit):
                explanation = (
                    f"Supplied {measurement.value} {measurement.unit}. The published goal uses "
                    f"'{unit or 'a unitless ratio'}'. Units were not converted."
                )
            elif measurement.value <= limit:
                status = CheckStatus.PASS
                target = label
                source = "web.dev field goal"
                explanation = (
                    f"Supplied value {measurement.value} {measurement.unit} meets {label}. "
                    "Guardian did not measure this."
                )
            else:
                status = CheckStatus.FAIL
                target = label
                source = "web.dev field goal"
                explanation = (
                    f"Supplied value {measurement.value} {measurement.unit} is over {label}. "
                    "Guardian did not measure this."
                )
        baseline_note = ""
        if measurement.baseline is not None:
            baseline_note = f" The caller also supplied a baseline of {measurement.baseline}."
        assessments.append(
            MetricAssessment(
                name=measurement.name,
                status=status,
                supplied_value=measurement.value,
                unit=measurement.unit,
                baseline=measurement.baseline,
                target=target,
                target_source=source,
                explanation=explanation + baseline_note,
            )
        )
    assessments.sort(key=lambda item: item.name.casefold())
    return assessments


def required_measurements(
    languages: list[str], frameworks: list[str], application_type: str
) -> list[str]:
    """Tell the caller what to measure. These are not results."""

    needed = [
        "Name the target metric and record a baseline in a stated environment before changing the hot path.",
    ]
    stack = {item.casefold() for item in (*languages, *frameworks, application_type)}
    if stack & {"react", "web", "frontend", "javascript", "typescript"}:
        needed.append(
            "For a user-facing view, capture LCP, INP, and CLS with a field or lab tool. "
            "Do not copy the 2.5s / 200ms / 0.1 goals in as if they were your measurements."
        )
    if stack & {"python", "fastapi", "api", "service", "postgresql"}:
        needed.append(
            "For an API or query change, record latency or query count before and after, "
            "with the same data and the same concurrency."
        )
    return needed
