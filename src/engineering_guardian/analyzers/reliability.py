"""Reliability guidance scaled to the system that was declared.

A library does not receive circuit breakers. A Kubernetes service does not
receive a lecture that omits probes.
"""

from engineering_guardian.models.contracts import ProjectProfile
from engineering_guardian.models.enums import ApplicationType, RiskLevel
from engineering_guardian.policies.model import deployment_tokens, normalize_many, normalize_token

_CORE = [
    "Return an explicit error for expected failures and keep the original cause.",
    "Set a timeout on every outbound call.",
    "Make a retried operation idempotent, or do not retry it.",
    "Bound request size, concurrency, and time spent in a handler.",
]

_SERVICE = [
    "Expose a health check that fails when the process cannot serve traffic.",
    "Close listeners and finish in-flight work on shutdown.",
    "Recover database connections after a dropped connection instead of caching a dead one.",
]

_DISTRIBUTED = [
    "Treat a delivered message as possibly duplicate and make the handler idempotent.",
    "Define what a partial failure does to related records.",
    "Document the consistency you actually provide if a dependency is unavailable.",
    "Keep a tested rollback for the deployment.",
]

_DATA = [
    "A backup that has not been restored is an unread file. Record a restore check for stateful data.",
]


def reliability_guidance(
    project: ProjectProfile,
    risk: RiskLevel,
    category: str,
) -> tuple[bool, list[str], list[str]]:
    frameworks = normalize_many(project.frameworks)
    deployments = deployment_tokens(project.deployment_environment)
    constraints = normalize_many(project.constraints)
    task = normalize_token(category) if category else ""
    distributed = bool(
        frameworks & {"kubernetes"}
        or deployments & {"kubernetes"}
        or task in {"infrastructure", "reliability"}
        or constraints & {"queue", "distributed"}
    )
    if project.application_type is ApplicationType.LIBRARY and not distributed:
        return (
            False,
            [],
            [
                "Circuit breakers, partitions, and queue handlers were omitted. This library does not run them."
            ],
        )
    guidance = list(_CORE)
    omitted: list[str] = []
    if project.application_type in {
        ApplicationType.API,
        ApplicationType.SERVICE,
        ApplicationType.MCP,
    }:
        guidance.extend(_SERVICE)
    else:
        omitted.append("Process health and shutdown steps were omitted for this application type.")
    if distributed or risk is RiskLevel.CRITICAL:
        guidance.extend(_DISTRIBUTED)
        if "queue" in constraints or "distributed" in constraints:
            guidance.append(
                "Bound queue concurrency and define what happens when a handler exceeds its time limit."
            )
        else:
            omitted.append("Queue concurrency was omitted because no queue was declared.")
        if project.application_type is not ApplicationType.LIBRARY:
            guidance.extend(_DATA)
    else:
        omitted.append(
            "Circuit breakers, partition handling, and disaster-recovery drills were omitted. "
            "The declared system is a single service without a queue or cluster."
        )
    return True, guidance, omitted
