"""Static bearer verification with an OAuth-shaped token result.

A later verifier can replace this class without changing the tools. It only
has to implement TokenVerifier.verify_token.
"""

import hashlib
import hmac
from collections.abc import Sequence

from mcp.server.auth.provider import AccessToken, TokenVerifier


class StaticTokenVerifier(TokenVerifier):
    """Compare bearer tokens without short-circuiting on length or which token matched."""

    def __init__(self, tokens: Sequence[str], resource: str) -> None:
        self._digests = tuple(
            hashlib.sha256(token.encode("utf-8")).digest() for token in tokens if token
        )
        self._resource = resource

    async def verify_token(self, token: str) -> AccessToken | None:
        digest = hashlib.sha256(token.encode("utf-8")).digest()
        matched = 0
        for expected in self._digests:
            matched |= int(hmac.compare_digest(digest, expected))
        if not matched:
            return None
        return AccessToken(
            token=token,
            client_id="static-bearer",
            scopes=["guardian:use"],
            resource=self._resource,
            subject="static-bearer",
        )
