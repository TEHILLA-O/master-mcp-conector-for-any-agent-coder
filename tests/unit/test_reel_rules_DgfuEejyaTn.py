"""Pre launch checks from the Bloopy and AI reel DgfuEejyaTn."""

from engineering_guardian.policies.registry import PolicyRegistry

REEL = "https://www.instagram.com/reel/DgfuEejyaTn/"

NEW_IDS = (
    "compliance.self-hosted-fonts",
    "compliance.session-recording-input-masking",
    "compliance.user-upload-copyright-agent",
)
STRENGTHENED_IDS = (
    "compliance.childrens-data",
    "compliance.price-transparency",
    "compliance.marketing-unsubscribe",
)


def _by_id() -> dict:
    return {policy.id: policy for policy in PolicyRegistry.load()}


def test_new_and_strengthened_records_cite_the_reel() -> None:
    policies = _by_id()
    for policy_id in NEW_IDS + STRENGTHENED_IDS:
        assert any(REEL in ref for ref in policies[policy_id].references), policy_id


def test_fonts_are_self_hosted() -> None:
    joined = " ".join(_by_id()["compliance.self-hosted-fonts"].mandatory)
    assert "fonts.googleapis.com" in joined
    assert "own domain" in joined


def test_session_recording_masks_typed_input() -> None:
    joined = " ".join(_by_id()["compliance.session-recording-input-masking"].mandatory).casefold()
    assert "mask" in joined
    assert "password" in joined


def test_user_uploads_have_a_copyright_report_path() -> None:
    joined = " ".join(_by_id()["compliance.user-upload-copyright-agent"].mandatory).casefold()
    assert "report" in joined
    assert "designated copyright agent" in joined


def test_strengthened_records_keep_original_rules() -> None:
    policies = _by_id()
    kids = policies["compliance.childrens-data"]
    assert "Asking for a date of birth and then ignoring it." in kids.anti_patterns
    assert any("signup form" in item for item in kids.mandatory)
    price = policies["compliance.price-transparency"]
    assert (
        "A checkout amount that does not match the plan the person selected." in price.anti_patterns
    )
    assert any("next to the buy or subscribe button" in item for item in price.mandatory)
    mail = policies["compliance.marketing-unsubscribe"]
    assert "A marketing blast to every account." in mail.anti_patterns
    assert any("real postal address" in item for item in mail.mandatory)
