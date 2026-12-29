"""Catalog 2026.12.3: security checks, paywall check, UI support patterns, routing."""

import pytest
from tests.conftest import profile
from tests.fixtures.scenarios import SCENARIO_A, SCENARIO_B, SCENARIO_C, SCENARIO_D

from engineering_guardian.models.enums import ApplicationType
from engineering_guardian.orchestration.classify import classify_task
from engineering_guardian.policies.areas import AREA_ORDER, group_by_area, policy_area
from engineering_guardian.policies.registry import PolicyRegistry
from engineering_guardian.policies.version import POLICY_VERSION

WARNING = "Warning if not followed for production apps"

NEW_SECURITY_IDS = (
    "security.nextjs-security-headers",
    "security.exposed-git-directory",
    "security.supabase-storage-policies",
    "security.client-trusted-pricing",
    "security.open-database",
    "security.third-party-script-integrity",
    "security.sms-pumping",
    "security.jwt-secret-strength",
    "security.account-takeover",
    "security.subdomain-takeover",
    "security.source-map-exposure",
    "security.user-impersonation",
    "security.ssrf",
    "security.paywall-domain-bypass",
)
STRENGTHENED_IDS = (
    "security.credential-stuffing",
    "security.prompt-injection",
    "security.path-traversal",
    "security.clickjacking",
    "security.redis-access-control",
    "backend.race-and-toctou",
)


def _by_id() -> dict:
    return {policy.id: policy for policy in PolicyRegistry.load()}


def test_catalog_version_and_count() -> None:
    assert POLICY_VERSION == "2026.12.10"
    assert len(PolicyRegistry.load()) == 160


@pytest.mark.parametrize("policy_id", NEW_SECURITY_IDS + STRENGTHENED_IDS)
def test_security_checks_carry_warning_prevention_and_pattern(policy_id: str) -> None:
    policy = _by_id()[policy_id]
    assert policy.summary.endswith(f"{WARNING}.")
    assert policy.mandatory[0].startswith(f"{WARNING}: ")
    assert len(policy.mandatory) >= 4
    assert any(item.startswith("Secure coding pattern: ") for item in policy.recommended)
    assert policy.verification
    prose = " ".join([policy.summary, *policy.mandatory, *policy.recommended])
    assert "\u2014" not in prose
    assert "\u2013" not in prose


def test_strengthened_policies_keep_their_original_rules() -> None:
    policies = _by_id()
    assert (
        "Resolve the path and reject anything that escapes the allowlisted root, including .., encoded separators, and absolute paths."
        in policies["security.path-traversal"].mandatory
    )
    assert (
        "Use a unique constraint for an idempotency key so two requests cannot both insert the win."
        in policies["backend.race-and-toctou"].recommended
    )
    assert "A Redis instance reachable from the internet with no password." in (
        policies["security.redis-access-control"].anti_patterns
    )


def test_paywall_check_covers_every_host() -> None:
    policy = _by_id()["security.paywall-domain-bypass"]
    joined = " ".join(policy.mandatory).casefold()
    assert "every host and subdomain" in joined
    assert "preview" in joined
    assert "another host" in policy.verification[0] or "other host" in policy.verification[0]


def test_ui_support_patterns_are_recommended_and_existing_ui_rules_are_intact() -> None:
    policies = _by_id()
    support = policies["frontend.ui-support-patterns"]
    assert len(support.recommended) == 20
    assert len(support.mandatory) == 1
    assert "Case holder. Recorded as spoken." in " ".join(support.recommended)
    craft = policies["frontend.visual-craft-and-antipatterns"]
    assert len(craft.mandatory) == 10
    assert len(craft.anti_patterns) == 20
    assert all(item.startswith(WARNING) for item in craft.anti_patterns)


def test_areas_group_every_policy() -> None:
    registry = PolicyRegistry.load()
    grouped = group_by_area(registry)
    assert tuple(grouped) == AREA_ORDER
    assert sum(len(ids) for ids in grouped.values()) == len(registry)
    policies = _by_id()
    assert policy_area(policies["security.ssrf"]) == "security"
    assert policy_area(policies["backend.race-and-toctou"]) == "security"
    assert policy_area(policies["compliance.face-recognition-consent"]) == "legal"
    assert policy_area(policies["frontend.ui-support-patterns"]) == "ui"
    assert policy_area(policies["general.bundled-skills"]) == "engineering"


_REACT = profile(
    languages=["typescript"], frameworks=["react"], application_type=ApplicationType.WEB
)
_API = profile()


@pytest.mark.parametrize(
    ("description", "project", "expected"),
    [
        ("Block SSRF in the link preview fetcher.", _API, "security"),
        ("Stop clickjacking on the payment button.", _REACT, "security"),
        ("Fix the path traversal in the download route.", _API, "security"),
        ("Rotate the weak JWT signing key.", _API, "security"),
        ("Prevent credential stuffing on login.", _API, "security"),
        ("Add a guard against SMS pumping on the send code route.", _API, "security"),
        ("Remove polyfill.io from the marketing site.", _REACT, "security"),
        ("Fix the race condition when two users redeem a coupon.", _API, "security"),
        ("Turn off public source maps for the dashboard.", _REACT, "security"),
        ("Limit the support team's impersonate user feature.", _API, "security"),
        ("Close the open Redis port.", _API, "security"),
        ("Check for subdomain takeover on old CNAMEs.", _API, "security"),
        ("Stop the paywall being skipped on another subdomain.", _REACT, "security"),
        ("Add row level security to the Supabase storage bucket.", _API, "security"),
        ("Add an index to the PostgreSQL orders table.", _API, "feature"),
        ("Make the dashboard button bigger on mobile.", _REACT, "ui"),
    ],
)
def test_security_routing(description: str, project, expected: str) -> None:
    assert classify_task(description, project) == expected


def test_scenario_routing_is_unchanged() -> None:
    assert classify_task(SCENARIO_A.description, SCENARIO_A.project) == "security"
    assert classify_task(SCENARIO_B.description, SCENARIO_B.project) == "ui"
    assert classify_task(SCENARIO_C.description, SCENARIO_C.project) == "mcp"
    assert classify_task(SCENARIO_D.description, SCENARIO_D.project) == "infrastructure"
