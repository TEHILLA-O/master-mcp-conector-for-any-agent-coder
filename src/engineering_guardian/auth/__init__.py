"""Authentication boundary for the MCP endpoint."""

from engineering_guardian.auth.verifier import StaticTokenVerifier

__all__ = ["StaticTokenVerifier"]
