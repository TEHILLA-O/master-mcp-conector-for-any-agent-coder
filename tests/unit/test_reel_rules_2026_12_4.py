"""Catalog 2026.12.4: launch cost and safety rules from the Omer reel Dg75BdYoAUQ."""

from engineering_guardian.policies.registry import PolicyRegistry
from engineering_guardian.policies.version import POLICY_VERSION

REEL = "https://www.instagram.com/reel/Dg75BdYoAUQ/"


def _by_id() -> dict:
    return {policy.id: policy for policy in PolicyRegistry.load()}


def test_catalog_version_and_count() -> None:
    assert POLICY_VERSION == "2026.12.10"
    assert len(PolicyRegistry.load()) == 160


def test_new_records_cite_the_reel() -> None:
    policies = _by_id()
    for policy_id in (
        "infrastructure.spend-caps-and-rate-limits",
        "compliance.text-message-consent",
    ):
        assert any(REEL in ref for ref in policies[policy_id].references)


def test_spend_caps_say_alerts_do_not_stop_spend() -> None:
    policy = _by_id()["infrastructure.spend-caps-and-rate-limits"]
    joined = " ".join([policy.summary, *policy.mandatory]).casefold()
    assert "hard spend cap" in joined
    assert "rate limit" in joined
    assert "alert on its own is not a cap" in joined


def test_text_message_consent_is_required_before_sending() -> None:
    policy = _by_id()["compliance.text-message-consent"]
    joined = " ".join(policy.mandatory).casefold()
    assert "before the first text is sent" in joined
    assert "consent record" in joined


def test_strengthened_records_keep_original_rules_and_cite_the_reel() -> None:
    policies = _by_id()
    db = policies["security.open-database"]
    assert "A Supabase table with row level security turned off." in db.anti_patterns
    assert any("every table in a database" in item for item in db.mandatory)
    ui = policies["frontend.ui"]
    assert (
        "Keyboard users can reach and operate every new control, and focus remains visible."
        in ui.mandatory
    )
    assert any("alt attribute" in item for item in ui.mandatory)
    trigger = policies["backend.circular-trigger-protection"]
    assert "A topic subscriber that publishes back to the same topic." in trigger.anti_patterns
    assert any(item.startswith("No self triggering functions") for item in trigger.mandatory)
    for policy in (db, ui, trigger):
        assert any(REEL in ref for ref in policy.references)
