"""Pre launch legal, privacy, consumer protection, and accessibility checklist."""

from engineering_guardian.models.contracts import RouteSkillsRequest
from engineering_guardian.policies.registry import PolicyRegistry
from engineering_guardian.policies.version import POLICY_VERSION
from engineering_guardian.skills.router import route_skills

NEW_IDS = (
    "compliance.cookie-policy-present",
    "compliance.data-minimization",
    "compliance.no-dark-patterns",
    "compliance.substantiated-claims",
    "compliance.business-details-present",
    "compliance.licensed-media",
)
STRENGTHENED_IDS = (
    "compliance.privacy-policy-present",
    "compliance.checkout-terms",
    "compliance.cookie-consent",
    "compliance.unticked-consent",
    "compliance.subprocessor-disclosure",
    "compliance.price-transparency",
    "compliance.authentic-testimonials",
    "compliance.childrens-data",
    "compliance.marketing-unsubscribe",
    "compliance.data-subject-requests",
    "frontend.ui",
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


def test_privacy_policy_is_linked_before_collection() -> None:
    text = _text("compliance.privacy-policy-present")
    assert "before any personal data is collected" in text
    assert "clear language" in text
    assert "waitlist" in text


def test_terms_and_refund_cover_signup_and_cooling_off() -> None:
    text = _text("compliance.checkout-terms")
    assert "signup" in text
    assert "cooling-off" in text
    assert "cancellation" in text
    assert "terms of service" in text


def test_cookie_policy_names_trackers_and_purposes() -> None:
    text = _text("compliance.cookie-policy-present")
    assert "cookie policy" in text
    assert "purpose" in text
    assert "footer" in text


def test_cookie_consent_requires_real_opt_in() -> None:
    text = _text("compliance.cookie-consent")
    assert "opt-in" in text
    assert "reject is as easy as accept" in text
    assert "continued browsing" in text


def test_form_consents_cover_terms_and_data_use() -> None:
    text = _text("compliance.unticked-consent")
    assert "terms" in text
    assert "data-use" in text
    assert "never pre-check" in text


def test_data_minimization_covers_forms_schemas_analytics_and_apis() -> None:
    text = _text("compliance.data-minimization")
    assert "forms" in text
    assert "schemas" in text
    assert "analytics" in text
    assert "api" in text


def test_third_party_sdk_audit_covers_pixels_and_consent() -> None:
    text = _text("compliance.subprocessor-disclosure")
    assert "pixel" in text
    assert "sdk" in text
    assert "consent" in text


def test_dark_patterns_cover_trick_opt_outs_and_hidden_toggles() -> None:
    text = _text("compliance.no-dark-patterns")
    assert "confirmshaming" in text
    assert "trick opt-out" in text
    assert "hidden toggle" in text


def test_price_transparency_covers_taxes_and_renewal_rate() -> None:
    text = _text("compliance.price-transparency")
    assert "taxes" in text
    assert "renewal rate" in text
    assert "upfront total" in text


def test_testimonials_flag_fake_trust_badges() -> None:
    text = _text("compliance.authentic-testimonials")
    assert "trust badge" in text
    assert "synthetic social proof" in text


def test_substantiated_claims_cover_marketing_and_health() -> None:
    text = _text("compliance.substantiated-claims")
    assert "marketing" in text
    assert "financial" in text
    assert "health" in text
    assert "legal" in text


def test_frontend_ui_covers_alt_contrast_and_keyboard() -> None:
    text = _text("frontend.ui")
    assert "meaningful alt text" in text
    assert "4.5:1" in text
    assert "3:1" in text
    assert "shift+tab" in text
    assert "escape" in text
    assert "keyboard trap" in text or "not trapped" in text


def test_business_details_require_entity_address_and_email() -> None:
    text = _text("compliance.business-details-present")
    assert "legal entity" in text
    assert "address" in text
    assert "support" in text


def test_childrens_data_requires_parental_consent() -> None:
    text = _text("compliance.childrens-data")
    assert "parental consent" in text
    assert "gdpr-k" in text
    assert "children's code" in text


def test_unsubscribe_is_one_click_with_preferences() -> None:
    text = _text("compliance.marketing-unsubscribe")
    assert "one-click" in text
    assert "preference management" in text


def test_licensed_media_requires_commercial_licence() -> None:
    text = _text("compliance.licensed-media")
    assert "commercial licence" in text
    assert "attribution" in text
    assert "fonts" in text


def test_data_deletion_has_self_service_flow() -> None:
    text = _text("compliance.data-subject-requests")
    assert "self-service" in text
    assert "gdpr" in text
    assert "ccpa" in text


def test_strengthened_records_keep_original_rules() -> None:
    policies = _by_id()
    assert (
        "A production signup with no privacy policy link."
        in policies["compliance.privacy-policy-present"].anti_patterns
    )
    assert (
        "A pay button with no terms link and no refund link."
        in policies["compliance.checkout-terms"].anti_patterns
    )
    assert (
        "Analytics loaded in the document head before the banner."
        in policies["compliance.cookie-consent"].anti_patterns
    )
    assert (
        "A newsletter box that is checked in the HTML."
        in policies["compliance.unticked-consent"].anti_patterns
    )
    assert (
        "An analytics or model SDK added with no change to the processor list."
        in policies["compliance.subprocessor-disclosure"].anti_patterns
    )
    assert (
        "A headline price that omits a mandatory fee revealed only at payment."
        in policies["compliance.price-transparency"].anti_patterns
    )
    assert (
        "Hard-coded five-star quotes written by the team and presented as customers."
        in policies["compliance.authentic-testimonials"].anti_patterns
    )
    assert (
        "Asking for a date of birth and then ignoring it."
        in policies["compliance.childrens-data"].anti_patterns
    )
    assert (
        "A marketing blast to every account."
        in policies["compliance.marketing-unsubscribe"].anti_patterns
    )
    assert (
        "An email address on the privacy policy with no owner and no status."
        in policies["compliance.data-subject-requests"].anti_patterns
    )
    assert "Color as the only signal for status." in policies["frontend.ui"].anti_patterns
    assert STRENGTHENED_IDS


def test_compliance_checklist_task_routes_to_compliance() -> None:
    result = route_skills(
        RouteSkillsRequest(
            task="Pre launch check: cookie policy, refund policy, dark patterns, and data deletion"
        )
    )
    assert "policy.compliance" in [match.id for match in result.matches]
