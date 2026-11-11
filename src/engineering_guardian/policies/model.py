"""Policy records and selection."""

from collections.abc import Iterable
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from engineering_guardian.models.enums import (
    RISK_RANK,
    SENSITIVITY_RANK,
    DataSensitivity,
    RiskLevel,
)
from engineering_guardian.policies.version import POLICY_VERSION


class Policy(BaseModel):
    """One versioned engineering policy. Empty selector lists mean no constraint."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str
    family: str
    summary: str
    applies_when: str
    mandatory: list[str]
    recommended: list[str]
    anti_patterns: list[str]
    verification: list[str]
    evidence: list[str]
    references: list[str]
    version: str = POLICY_VERSION
    languages: list[str] = Field(default_factory=list)
    frameworks: list[str] = Field(default_factory=list)
    application_types: list[str] = Field(default_factory=list)
    categories: list[str] = Field(default_factory=list)
    deployments: list[str] = Field(default_factory=list)
    min_sensitivity: DataSensitivity | None = None
    min_risk: RiskLevel | None = None
    # "all" requires every non-empty selector to hit. "any" requires one of them.
    selector_mode: Literal["all", "any"] = "all"


class PolicyQuery(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    languages: frozenset[str] = frozenset()
    frameworks: frozenset[str] = frozenset()
    application_types: frozenset[str] = frozenset()
    deployments: frozenset[str] = frozenset()
    category: str = ""
    sensitivity: DataSensitivity = DataSensitivity.INTERNAL
    risk: RiskLevel = RiskLevel.MEDIUM


_ALIASES = {
    "py": "python",
    "python3": "python",
    "ts": "typescript",
    "tsx": "typescript",
    "js": "javascript",
    "jsx": "javascript",
    "node": "javascript",
    "nodejs": "javascript",
    "pg": "postgresql",
    "postgres": "postgresql",
    "psql": "postgresql",
    "k8s": "kubernetes",
    "kube": "kubernetes",
    "next": "react",
    "nextjs": "react",
    "next.js": "react",
    "reactjs": "react",
    "fast api": "fastapi",
    "starlette": "fastapi",
    "docker-compose": "docker",
    "container": "docker",
    "mcp-server": "mcp",
    "modelcontextprotocol": "mcp",
}


def normalize_token(value: str) -> str:
    token = value.strip().casefold().replace("_", "-")
    return _ALIASES.get(token, token)


def normalize_many(values: Iterable[str]) -> frozenset[str]:
    return frozenset(normalize_token(item) for item in values if item.strip())


def deployment_tokens(value: str) -> frozenset[str]:
    raw = value.replace("/", " ").replace(",", " ").replace(";", " ")
    return normalize_many(raw.split())


def _fits(selected: list[str], have: frozenset[str]) -> bool:
    if not selected:
        return True
    return bool(normalize_many(selected) & have)


def _selector_hits(policy: Policy, query: PolicyQuery) -> list[bool]:
    checks: list[bool] = []
    if policy.languages:
        checks.append(_fits(policy.languages, query.languages))
    if policy.frameworks:
        checks.append(_fits(policy.frameworks, query.frameworks))
    if policy.application_types:
        checks.append(_fits(policy.application_types, query.application_types))
    if policy.deployments:
        checks.append(_fits(policy.deployments, query.deployments))
    if policy.categories:
        checks.append(query.category in policy.categories)
    return checks


def policy_matches(policy: Policy, query: PolicyQuery) -> bool:
    hits = _selector_hits(policy, query)
    if hits:
        matched = any(hits) if policy.selector_mode == "any" else all(hits)
        if not matched:
            return False
    sensitivity_too_low = (
        policy.min_sensitivity is not None
        and SENSITIVITY_RANK[query.sensitivity] < SENSITIVITY_RANK[policy.min_sensitivity]
    )
    risk_too_low = (
        policy.min_risk is not None and RISK_RANK[query.risk] < RISK_RANK[policy.min_risk]
    )
    return not sensitivity_too_low and not risk_too_low
