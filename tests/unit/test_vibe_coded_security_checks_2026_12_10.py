"""Vibe-coded app security checks added or strengthened in catalog 2026.12.10."""

import pytest

from engineering_guardian.models.contracts import RouteSkillsRequest
from engineering_guardian.policies.registry import PolicyRegistry
from engineering_guardian.policies.version import POLICY_VERSION
from engineering_guardian.skills.router import route_skills

WARNING = "Warning if not followed for production apps"
SOURCE = "vibe-coded app security checklists supplied for this catalog audit"

NEW_IDS = (
    "security.seeded-admin-accounts",
    "security.coupon-redemption-abuse",
    "security.otp-brute-force-protection",
)
STRENGTHENED_IDS = (
    "security.identity",
    "security.webhook-signatures",
    "security.client-trusted-pricing",
)
COVERED_IDS = (
    "security.client-trusted-pricing",
    "security.mass-assignment",
    "security.excessive-agency",
    "security.open-database",
    "security.prompt-injection",
    "security.backend",
    "security.direct-view-access-control",
)


def _by_id() -> dict:
    return {policy.id: policy for policy in PolicyRegistry.load()}


def _text(policy_id: str) -> str:
    policy = _by_id()[policy_id]
    return " ".join(
        [policy.summary, *policy.mandatory, *policy.recommended, *policy.anti_patterns]
    ).casefold()


def test_catalog_version_and_count() -> None:
    assert POLICY_VERSION == "2026.12.10"
    assert len(PolicyRegistry.load()) == 160


def test_new_records_are_in_the_registry() -> None:
    policies = _by_id()
    for policy_id in NEW_IDS:
        assert policy_id in policies, policy_id


@pytest.mark.parametrize("policy_id", NEW_IDS)
def test_new_security_checks_carry_warning_prevention_and_pattern(policy_id: str) -> None:
    policy = _by_id()[policy_id]
    assert policy.summary.endswith(f"{WARNING}.")
    assert policy.mandatory[0].startswith(f"{WARNING}: ")
    assert len(policy.mandatory) >= 4
    assert any(item.startswith("Secure coding pattern: ") for item in policy.recommended)
    assert policy.verification
    prose = " ".join([policy.summary, *policy.mandatory, *policy.recommended])
    assert "\u2014" not in prose
    assert "\u2013" not in prose
    assert any(SOURCE in ref for ref in policy.references)


def test_seeded_admin_accounts_are_removed_before_launch() -> None:
    text = _text("security.seeded-admin-accounts")
    assert "delete or disable" in text
    assert "before launch" in text
    assert "hardcode" in text
    assert "seed" in text


def test_identity_revokes_keys_exposed_in_client_code() -> None:
    text = _text("security.identity")
    assert "keep secret api keys" in text
    assert "on the server" in text
    assert "revoked" in text
    assert "replaced" in text
    assert "moving the exposed secret" in text
    policies = _by_id()
    assert (
        "Store credentials in a secret manager or environment, not in source, and document how to rotate them."
        in policies["security.identity"].mandatory
    )


def test_coupon_redemption_is_atomic_and_capped() -> None:
    text = _text("security.coupon-redemption-abuse")
    assert "atomic" in text
    assert "per-user" in text
    assert "per-order" in text
    assert "stacking" in text
    assert "race" in text


def test_payment_webhooks_require_gateway_status() -> None:
    webhook = _text("security.webhook-signatures")
    pricing = _text("security.client-trusted-pricing")
    assert "gateway" in webhook
    assert "paid" in webhook
    assert "gateway" in pricing
    policies = _by_id()
    assert (
        "Verify a signature or MAC with a secret compared in constant time, and reject a timestamp outside a short window."
        in policies["security.webhook-signatures"].mandatory
    )
    assert (
        "Send only product ids, quantities, and coupon codes from the client. Look up the price and compute the total on the server."
        in policies["security.client-trusted-pricing"].mandatory
    )


def test_otp_codes_are_capped_locked_and_short_lived() -> None:
    text = _text("security.otp-brute-force-protection")
    assert "6-digit" in text
    assert "attempt" in text
    assert "lockout" in text
    assert "ttl" in text
    assert "exponential backoff" in text


def test_already_covered_checks_keep_their_original_rules() -> None:
    policies = _by_id()
    for policy_id in COVERED_IDS:
        assert policy_id in policies, policy_id
    assert "reject a negative or out of range value" in _text("security.client-trusted-pricing")
    assert "strip role" in _text("security.mass-assignment")
    assert "stop and ask the human" in _text("security.excessive-agency")
    assert "row level security on every table" in _text("security.open-database")
    assert "approve an action" in _text("security.prompt-injection")
    assert "authorize the specific object" in _text("security.backend")
    assert "object ownership" in _text("security.direct-view-access-control")
    assert STRENGTHENED_IDS


def test_seeded_admin_task_routes_to_security() -> None:
    result = route_skills(RouteSkillsRequest(task="Remove the seeded admin account before launch"))
    assert "policy.security" in [match.id for match in result.matches]


def test_coupon_reuse_task_routes_to_security() -> None:
    result = route_skills(RouteSkillsRequest(task="Stop coupon reuse and promo code stacking"))
    assert "policy.security" in [match.id for match in result.matches]


def test_otp_brute_force_task_routes_to_security() -> None:
    result = route_skills(RouteSkillsRequest(task="Prevent otp brute force on the login code"))
    assert "policy.security" in [match.id for match in result.matches]
