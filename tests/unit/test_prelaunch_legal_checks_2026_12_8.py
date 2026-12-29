"""Pre launch legal checks strengthened from the Murphmaxxing checklist."""

from engineering_guardian.models.contracts import RouteSkillsRequest
from engineering_guardian.policies.registry import PolicyRegistry
from engineering_guardian.policies.version import POLICY_VERSION
from engineering_guardian.skills.router import route_skills

SOURCE = "https://www.murphmaxxing.com/vault/10-ways-to-get-your-app-sued"

STRENGTHENED_IDS = (
    "compliance.privacy-policy-present",
    "compliance.privacy-collection-disclosure",
    "compliance.ai-processing-disclosure",
    "compliance.subprocessor-disclosure",
    "compliance.promised-deletion",
    "infrastructure.public-object-storage",
    "compliance.authentic-testimonials",
    "compliance.cancel-parity",
    "compliance.trial-renewal-notice",
    "compliance.crisis-signposting",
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


def test_strengthened_records_cite_the_checklist() -> None:
    policies = _by_id()
    for policy_id in STRENGTHENED_IDS:
        assert policy_id in policies, policy_id
        assert any(SOURCE in ref for ref in policies[policy_id].references), policy_id


def test_privacy_policy_must_be_reachable() -> None:
    text = _text("compliance.privacy-policy-present")
    assert "reachable" in text
    assert "footer" in text
    assert "signup" in text
    assert "uk gdpr" in text
    assert "ccpa" in text


def test_collection_disclosure_covers_forms_auth_analytics_and_models() -> None:
    text = _text("compliance.privacy-collection-disclosure")
    assert "forms" in text
    assert "auth" in text
    assert "analytics" in text
    assert "database models" in text


def test_ai_processing_disclosure_covers_sdks_and_training() -> None:
    text = _text("compliance.ai-processing-disclosure")
    assert "sdk" in text
    assert "training" in text
    assert "ai usage" in text


def test_subprocessor_disclosure_names_storage_and_auth() -> None:
    text = _text("compliance.subprocessor-disclosure")
    assert "storage" in text
    assert "auth" in text
    assert "ai providers" in text
    assert "payments" in text


def test_promised_deletion_purges_object_storage() -> None:
    text = _text("compliance.promised-deletion")
    assert "s3" in text
    assert "r2" in text
    assert "supabase" in text
    assert "gcs" in text
    assert "blob" in text
    assert "soft-delet" in text


def test_private_uploads_are_not_public_read() -> None:
    text = _text("infrastructure.public-object-storage")
    assert "public-read" in text
    assert "anonymous listing" in text


def test_testimonials_flag_placeholder_and_ai_generated_copy() -> None:
    text = _text("compliance.authentic-testimonials")
    assert "placeholder" in text
    assert "ai-generated" in text
    assert "logos" in text
    assert "star ratings" in text
    assert "dmcc" in text
    assert "ftc" in text


def test_cancel_parity_requires_self_serve_click_to_cancel() -> None:
    text = _text("compliance.cancel-parity")
    assert "click-to-cancel" in text
    assert "self-serve" in text
    assert "support only" in text
    assert "dmcc" in text


def test_trial_requires_reminder_and_billing_disclosure() -> None:
    text = _text("compliance.trial-renewal-notice")
    assert "pre-charge" in text
    assert "billing disclosure" in text
    assert "reminder" in text


def test_chatbot_has_crisis_and_helpline_response() -> None:
    text = _text("compliance.crisis-signposting")
    assert "self-harm" in text
    assert "helpline" in text
    assert "escalation" in text


def test_strengthened_records_keep_original_rules() -> None:
    policies = _by_id()
    assert (
        "A production signup with no privacy policy link."
        in policies["compliance.privacy-policy-present"].anti_patterns
    )
    assert (
        "A policy that says the app collects nothing while the form stores an email and a profile."
        in policies["compliance.privacy-collection-disclosure"].anti_patterns
    )
    assert (
        "Prompts sent to a provider while the policy never mentions automated processing."
        in policies["compliance.ai-processing-disclosure"].anti_patterns
    )
    assert (
        "A delete button that sets a hidden flag and leaves the file in the bucket."
        in policies["compliance.promised-deletion"].anti_patterns
    )
    assert (
        "Hard-coded five-star quotes written by the team and presented as customers."
        in policies["compliance.authentic-testimonials"].anti_patterns
    )
    assert (
        "Signup in one click and cancellation only through an email the user must compose."
        in policies["compliance.cancel-parity"].anti_patterns
    )
    assert (
        "A trial button that does not mention the later charge."
        in policies["compliance.trial-renewal-notice"].anti_patterns
    )
    assert (
        "A general assistant with no crisis branch."
        in policies["compliance.crisis-signposting"].anti_patterns
    )
    assert (
        "A bucket policy with Principal * on user uploads."
        in policies["infrastructure.public-object-storage"].anti_patterns
    )
    assert (
        "A user uploads bucket marked public with a download all button for every file users uploaded."
        in policies["infrastructure.public-object-storage"].anti_patterns
    )


def test_prelaunch_legal_task_routes_to_compliance() -> None:
    result = route_skills(
        RouteSkillsRequest(
            task="Pre launch check: privacy policy, fake testimonials, and chatbot self-harm response"
        )
    )
    assert "policy.compliance" in [match.id for match in result.matches]
