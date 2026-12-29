"""Vulnerability checks from the Ryan Naghibzadeh reel DgHE7O6Omft."""

from engineering_guardian.policies.registry import PolicyRegistry
from engineering_guardian.policies.version import POLICY_VERSION

REEL = "https://www.instagram.com/reel/DgHE7O6Omft/"

NEW_IDS = (
    "security.refund-revokes-entitlement",
    "compliance.upload-location-metadata",
)
STRENGTHENED_IDS = (
    "security.account-enumeration",
    "security.direct-view-access-control",
    "security.client-trusted-pricing",
    "security.account-takeover",
    "security.vector-store-isolation",
    "compliance.promised-deletion",
    "security.email-sender-authentication",
    "security.source-map-exposure",
    "general.api",
    "infrastructure.public-object-storage",
)


def _by_id() -> dict:
    return {policy.id: policy for policy in PolicyRegistry.load()}


def _text(policy_id: str) -> str:
    policy = _by_id()[policy_id]
    return " ".join(policy.mandatory + policy.anti_patterns).casefold()


def test_catalog_version_and_count() -> None:
    assert POLICY_VERSION == "2026.12.10"
    assert len(PolicyRegistry.load()) == 160


def test_new_and_strengthened_records_cite_the_reel() -> None:
    policies = _by_id()
    for policy_id in NEW_IDS + STRENGTHENED_IDS:
        assert any(REEL in ref for ref in policies[policy_id].references), policy_id


def test_refund_removes_paid_access() -> None:
    text = _text("security.refund-revokes-entitlement")
    assert "refund" in text
    assert "entitlement" in text


def test_uploads_lose_location_metadata() -> None:
    text = _text("compliance.upload-location-metadata")
    assert "gps" in text
    assert "strip" in text


def test_strengthened_records_carry_the_reel_rules() -> None:
    expected = {
        "security.account-enumeration": "generic message",
        "security.direct-view-access-control": "/api/users",
        "security.client-trusted-pricing": "is_premium",
        "security.vector-store-isolation": "other users uploaded",
        "compliance.promised-deletion": "deleted flag",
        "security.email-sender-authentication": "spf and dmarc",
        "security.source-map-exposure": "sources panel",
        "general.api": "db_password",
        "infrastructure.public-object-storage": "download all",
    }
    for policy_id, needle in expected.items():
        assert needle in _text(policy_id), policy_id
    takeover = _text("security.account-takeover")
    assert "extra recipient address" in takeover
    assert "stay logged in" in takeover


def test_strengthened_records_keep_original_rules() -> None:
    policies = _by_id()
    assert (
        "404 for an unknown email and 401 for a wrong password."
        in policies["security.account-enumeration"].anti_patterns
    )
    assert (
        "Revoke other sessions and refresh tokens after a password reset or a credential change."
        in policies["security.account-takeover"].mandatory
    )
    assert (
        "One global index and a prompt that says not to reveal other users."
        in policies["security.vector-store-isolation"].anti_patterns
    )
    assert (
        "A delete button that sets a hidden flag and leaves the file in the bucket."
        in policies["compliance.promised-deletion"].anti_patterns
    )
    assert (
        "Return a stable error shape that does not include secrets, queries, or stack traces."
        in policies["general.api"].mandatory
    )
