"""Compare baseline and Guardian arms from supplied scores.

This function does not run an agent and does not turn a small sample into a percentage.
"""

from engineering_guardian.benchmarks.suite import SUITE
from engineering_guardian.models.assurance import BenchmarkResult, TaskScore

_LIMITATIONS = [
    "The suite was not executed by this call. Scores are the caller's measurements.",
    "No quality percentage is computed.",
    "A difference on a small sample is not a reason to rewrite a required policy by itself.",
]


def compare_benchmark(scores: list[TaskScore]) -> BenchmarkResult:
    grouped: dict[str, dict[str, TaskScore]] = {}
    for score in scores:
        grouped.setdefault(score.task_id, {})[score.arm] = score
    paired = [
        task_id for task_id, arms in grouped.items() if "baseline" in arms and "guardian" in arms
    ]
    helped: list[str] = []
    worse: list[str] = []
    same: list[str] = []
    delta = 0
    for task_id in sorted(paired):
        base = grouped[task_id]["baseline"]
        guard = grouped[task_id]["guardian"]
        delta += guard.hidden_passed - base.hidden_passed
        outcome = _outcome(base, guard)
        if outcome == "helped":
            helped.append(task_id)
        elif outcome == "worse":
            worse.append(task_id)
        else:
            same.append(task_id)
    count = len(paired)
    if count < 5:
        uncertainty = (
            f"{count} paired task(s). The sample is below 5, so a difference is descriptive only. "
            "No confidence interval is computed."
        )
    else:
        uncertainty = (
            f"{count} paired tasks. Treat the direction as a signal and repeat the suite "
            "before changing a required gate. This build does not compute a p-value."
        )
    recommendations: list[str] = []
    if worse:
        recommendations.append(
            "Review the gates used on " + ", ".join(worse) + " before tightening policy."
        )
    if helped:
        recommendations.append(
            "Keep the regression and evidence gates. They matched better outcomes on "
            + ", ".join(helped)
            + "."
        )
    if not helped and not worse:
        recommendations.append(
            "Do not change a required gate. This sample shows no directional effect."
        )
    return BenchmarkResult(
        suite=list(SUITE),
        executed=False,
        paired_tasks=count,
        uncertainty=uncertainty,
        helped=helped,
        no_effect=same,
        worse=worse,
        hidden_passed_delta=delta,
        policy_recommendations=recommendations,
        limitations=_LIMITATIONS,
    )


def _outcome(base: TaskScore, guard: TaskScore) -> str:
    better = (
        guard.security_defects < base.security_defects
        or guard.regressions < base.regressions
        or guard.hidden_passed > base.hidden_passed
    )
    worse = (
        guard.security_defects > base.security_defects
        or guard.regressions > base.regressions
        or guard.hidden_passed < base.hidden_passed
    )
    if worse:
        return "worse"
    if better:
        return "helped"
    return "same"
