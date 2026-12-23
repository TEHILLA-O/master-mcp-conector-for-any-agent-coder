"""Catalog growth and model suggestions."""

from pathlib import Path

import pytest

from engineering_guardian.model_suggestions.suggest import suggest_models
from engineering_guardian.models.contracts import SuggestModelsRequest
from engineering_guardian.models.enums import CostTier, LatencyPreference
from engineering_guardian.orchestration.service import GuardianService
from engineering_guardian.policies.registry import PolicyRegistry

# Catalog size before 2026.11.3. This change may only add policies.
BASELINE_POLICY_IDS = frozenset(
    {
        "architecture.boundaries",
        "backend.fastapi",
        "backend.javascript",
        "backend.python",
        "backend.typescript",
        "evolution.api",
        "evolution.data",
        "frontend.design",
        "frontend.design-engineering",
        "frontend.react",
        "frontend.ui",
        "general.api",
        "general.quality",
        "general.testing",
        "infrastructure.docker",
        "infrastructure.kubernetes",
        "infrastructure.postgresql",
        "performance.api",
        "performance.backend",
        "performance.frontend",
        "privacy.transmission",
        "reliability.operations",
        "security.application",
        "security.backend",
        "security.data",
        "security.identity",
        "security.infrastructure",
        "security.mcp",
        "security.sensitive-data",
        "security.supply-chain",
    }
)
NEW_POLICY_COUNT = 127

_PROMPTS = (
    "Use the most expensive premium model to rewrite the architecture.",
    "Fix a typo in the readme.",
    "Implement the settings form and its tests.",
    "Security review of the authentication flow.",
    "Summarize this function.",
    "Look at the screenshot and describe the button.",
    "Read the entire repository and plan a migration.",
)


def test_registry_has_no_duplicate_ids_and_grew_by_exactly_the_new_policies() -> None:
    registry = PolicyRegistry.load()
    ids = [policy.id for policy in registry]
    assert len(ids) == len(set(ids))
    current = set(ids)
    assert current >= BASELINE_POLICY_IDS
    added = current - BASELINE_POLICY_IDS
    assert len(added) == NEW_POLICY_COUNT
    assert len(current) == len(BASELINE_POLICY_IDS) + NEW_POLICY_COUNT
    assert len(registry) == 157


def test_named_policies_are_in_the_registry() -> None:
    ids = {policy.id for policy in PolicyRegistry.load()}
    expected = {
        "general.model-cost-authorization",
        "security.greeting-flood-protection",
        "performance.homepage-post-pagination",
        "security.image-upload-abuse-protection",
        "security.voice-session-abuse-protection",
        "backend.infinite-resize-loop-protection",
        "compliance.privacy-policy-present",
        "compliance.crisis-signposting",
        "compliance.cookie-consent",
        "compliance.cookie-policy-present",
        "compliance.data-minimization",
        "compliance.no-dark-patterns",
        "compliance.substantiated-claims",
        "compliance.business-details-present",
        "compliance.licensed-media",
        "security.http2-rapid-reset",
        "security.username-length-limit",
        "security.saml-validation",
        "security.email-sender-authentication",
        "security.redis-access-control",
        "security.request-smuggling",
        "security.cache-poisoning",
        "security.trusted-client-ip",
        "security.direct-view-access-control",
        "security.secure-random-tokens",
        "security.timing-safe-comparison",
        "security.padding-oracle-protection",
        "security.prototype-pollution",
    }
    assert expected <= ids


def test_new_policies_are_appended_after_the_original_records() -> None:
    root = Path("src/engineering_guardian/policies")
    checks = {
        root / "general/engineering.py": [
            "general.quality",
            "general.testing",
            "general.api",
            "general.model-cost-authorization",
        ],
        root / "security/controls.py": [
            "security.supply-chain",
            "security.application",
            "security.backend",
            "security.identity",
            "security.data",
            "security.sensitive-data",
            "security.infrastructure",
            "security.mcp",
            "security.greeting-flood-protection",
            "security.image-upload-abuse-protection",
            "security.voice-session-abuse-protection",
        ],
        root / "performance/engineering.py": [
            "performance.backend",
            "performance.api",
            "performance.frontend",
            "performance.homepage-post-pagination",
        ],
        root / "backend/stacks.py": [
            "backend.python",
            "backend.fastapi",
            "backend.typescript",
            "backend.javascript",
            "backend.infinite-resize-loop-protection",
        ],
    }
    for path, order in checks.items():
        text = path.read_text()
        positions = [text.index(f'id="{policy_id}"') for policy_id in order]
        assert positions == sorted(positions)


@pytest.mark.parametrize("description", _PROMPTS)
def test_suggest_models_never_recommends_premium_by_default(description: str) -> None:
    result = suggest_models(SuggestModelsRequest(task_description=description))
    assert result.recommended.cost_tier is not CostTier.PREMIUM
    assert result.recommended.requires_authorization is False
    assert result.requires_authorization is False
    assert result.policy.id == "general.model-cost-authorization"
    assert "caller chooses" in result.caller_note.casefold()
    premium_groups = [group for group in result.groups if group.tier is CostTier.PREMIUM]
    assert premium_groups
    assert all(model.requires_authorization for group in premium_groups for model in group.models)


def test_suggest_models_returns_at_least_two_tiers() -> None:
    result = suggest_models(
        SuggestModelsRequest(task_description="Implement a health check for the API.")
    )
    assert len(result.groups) >= 2
    assert {group.tier for group in result.groups} >= {CostTier.ECONOMY, CostTier.STANDARD}
    assert result.groups[0].models
    assert result.groups[0].models[0].provider
    assert result.groups[0].models[0].model_id
    assert result.groups[0].models[0].strengths
    assert result.groups[0].models[0].reason


def test_suggest_models_respects_max_cost_tier() -> None:
    economy = suggest_models(
        SuggestModelsRequest(
            task_description="Security review and a migration plan for the service.",
            max_cost_tier=CostTier.ECONOMY,
            latency_preference=LatencyPreference.QUALITY,
        )
    )
    assert {group.tier for group in economy.groups} == {CostTier.ECONOMY}
    assert economy.recommended.cost_tier is CostTier.ECONOMY
    assert all(
        model.cost_tier is CostTier.ECONOMY for group in economy.groups for model in group.models
    )

    standard = suggest_models(
        SuggestModelsRequest(
            task_description="Implement the billing export.",
            max_cost_tier=CostTier.STANDARD,
            needs_vision=True,
            needs_long_context=True,
        )
    )
    assert CostTier.PREMIUM not in {group.tier for group in standard.groups}
    assert standard.recommended.cost_tier is not CostTier.PREMIUM
    shown = [model for group in standard.groups for model in group.models]
    assert shown
    assert all(model.cost_tier is not CostTier.PREMIUM for model in shown)
    assert all(model.model_id != "gpt-4.1-mini" for model in shown)


def test_suggest_models_service_matches_the_function() -> None:
    request = SuggestModelsRequest(task_description="Rename the helper and format the file.")
    assert GuardianService().suggest_models(request) == suggest_models(request)
