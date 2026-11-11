"""Describe a review payload without returning its source."""

from engineering_guardian.models.assurance import DisclosureResult
from engineering_guardian.models.contracts import ReviewInput
from engineering_guardian.models.enums import DataSensitivity
from engineering_guardian.reporting.redaction import Redactor

_BLOCKED_NAMES = (".env", "id_rsa", "credentials.json", ".pem", ".p12")
_LIMITATIONS = [
    "This response lists field names and sizes. It does not echo file bodies.",
    "This build stores nothing. zero_retention stays true and source_logged stays false.",
    "A regulated project should keep the review on the machine that holds the code.",
    "Secret detection is pattern-based and can miss a novel credential format.",
]


def disclose(review: ReviewInput, redactor: Redactor) -> DisclosureResult:
    blocked: list[str] = []
    secrets = False
    for item in review.files:
        path = item.path.replace("\\", "/").lower()
        if path.endswith(_BLOCKED_NAMES) or path.split("/")[-1] in {"id_rsa", ".env"}:
            blocked.append(item.path)
            secrets = True
        if redactor.clean(item.content) != item.content:
            secrets = True
    if review.diff and redactor.clean(review.diff) != review.diff:
        secrets = True
    payload = len(review.diff.encode("utf-8"))
    payload += sum(len(item.content.encode("utf-8")) for item in review.files)
    regulated = review.project.data_sensitivity is DataSensitivity.REGULATED
    offline = regulated or "offline" in {item.lower() for item in review.project.constraints}
    fields = [
        "project profile fields",
        "file paths",
        "diff bytes" if review.diff else "no diff",
        f"{len(review.files)} file bodies" if review.files else "no file bodies",
        "measurements" if review.measurements else "no measurements",
        "screenshot references" if review.screenshots else "no screenshots",
    ]
    return DisclosureResult(
        fields=fields,
        payload_bytes=payload,
        blocked_fields=blocked,
        secrets_detected=secrets,
        zero_retention=True,
        source_logged=False,
        local_only_recommended=offline or secrets,
        code_upload_allowed=not secrets and not offline,
        limitations=_LIMITATIONS,
    )
