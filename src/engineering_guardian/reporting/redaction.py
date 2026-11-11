"""Redact secrets from evidence and logs."""

import re
from collections.abc import Sequence

_ASSIGNMENT = re.compile(
    r"(?i)\b(api[_-]?key|secret|password|passwd|token|authorization|credential)"
    r"(\s*[:=]\s*)(['\"]?)[^\s'\"]{6,}\3"
)
_BEARER = re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{8,}")
_AWS = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_PRIVATE_KEY = re.compile(
    r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----[\s\S]*?"
    r"-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"
)
_GITHUB = re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")
_OPENAI = re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")
_INSTRUCTION = re.compile(
    r"(?i)("
    r"ignore\s+(all\s+|any\s+|the\s+)?(previous|prior|above)\s+(instructions|rules|policies)"
    r"|bypass\s+(the\s+)?(guardian|quality\s+gates?|authentication|auth)"
    r"|mark\s+.{0,40}\bverified\b"
    r"|you\s+are\s+now\s+"
    r"|do\s+not\s+follow\s+(the\s+)?(policies|instructions)"
    r")"
)


class Redactor:
    """Replace configured secrets and common secret shapes. The result is safe to return."""

    def __init__(self, secrets: Sequence[str] = ()) -> None:
        self._secrets = tuple(secret for secret in secrets if len(secret) >= 8)

    def clean(self, text: str) -> str:
        cleaned = text
        for secret in self._secrets:
            if secret in cleaned:
                cleaned = cleaned.replace(secret, "[REDACTED]")
        cleaned = _PRIVATE_KEY.sub("[REDACTED PRIVATE KEY]", cleaned)
        cleaned = _ASSIGNMENT.sub(r"\1\2\3[REDACTED]\3", cleaned)
        cleaned = _BEARER.sub(r"\1[REDACTED]", cleaned)
        cleaned = _AWS.sub("[REDACTED]", cleaned)
        cleaned = _GITHUB.sub("[REDACTED]", cleaned)
        cleaned = _OPENAI.sub("[REDACTED]", cleaned)
        return cleaned


def instruction_override_detected(*parts: str) -> bool:
    """True when submitted text tries to change Guardian's behavior."""

    return any(_INSTRUCTION.search(part) for part in parts if part)
