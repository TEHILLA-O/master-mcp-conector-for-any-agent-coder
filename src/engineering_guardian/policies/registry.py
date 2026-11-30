"""Load and select the versioned policy catalog."""

from collections.abc import Iterator

from engineering_guardian.policies.assurance import POLICIES as ASSURANCE
from engineering_guardian.policies.backend.stacks import POLICIES as BACKEND
from engineering_guardian.policies.compliance.consumer import POLICIES as COMPLIANCE
from engineering_guardian.policies.frontend.ui import POLICIES as FRONTEND
from engineering_guardian.policies.general.engineering import POLICIES as GENERAL
from engineering_guardian.policies.infrastructure.platforms import POLICIES as INFRASTRUCTURE
from engineering_guardian.policies.model import Policy, PolicyQuery, normalize_many, policy_matches
from engineering_guardian.policies.performance.engineering import POLICIES as PERFORMANCE
from engineering_guardian.policies.security.controls import POLICIES as SECURITY


class PolicyRegistry:
    def __init__(self, policies: tuple[Policy, ...]) -> None:
        ids = [policy.id for policy in policies]
        duplicates = sorted({policy_id for policy_id in ids if ids.count(policy_id) > 1})
        if duplicates:
            raise ValueError(f"Duplicate policy ids: {', '.join(duplicates)}")
        self._policies = tuple(sorted(policies, key=lambda policy: policy.id))

    @classmethod
    def load(cls) -> "PolicyRegistry":
        return cls(
            GENERAL
            + SECURITY
            + BACKEND
            + FRONTEND
            + PERFORMANCE
            + INFRASTRUCTURE
            + ASSURANCE
            + COMPLIANCE
        )

    def __len__(self) -> int:
        return len(self._policies)

    def __iter__(self) -> Iterator[Policy]:
        return iter(self._policies)

    def select(self, query: PolicyQuery) -> list[Policy]:
        return [policy for policy in self._policies if policy_matches(policy, query)]

    def known_languages(self) -> frozenset[str]:
        return normalize_many(
            language for policy in self._policies for language in policy.languages
        )

    def known_frameworks(self) -> frozenset[str]:
        return normalize_many(
            framework for policy in self._policies for framework in policy.frameworks
        )

    def known_deployments(self) -> frozenset[str]:
        return normalize_many(item for policy in self._policies for item in policy.deployments)
