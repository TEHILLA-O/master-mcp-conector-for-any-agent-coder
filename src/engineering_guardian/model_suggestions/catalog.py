"""Relative model catalog for guardian_suggest_models.

Prices, model ids, and tier placement need periodic review against provider
pricing pages. Tiers here are relative labels, not invoices. This module does
not call a provider and does not store a dollar price.
"""

from dataclasses import dataclass

from engineering_guardian.models.enums import CostTier


@dataclass(frozen=True)
class CatalogEntry:
    provider: str
    model_id: str
    cost_tier: CostTier
    strengths: tuple[str, ...]
    vision: bool
    long_context: bool
    # "low" answers first. "balanced" and "high" are slower relative labels.
    latency: str


# Review this table when provider pricing or model names change.
CATALOG: tuple[CatalogEntry, ...] = (
    CatalogEntry(
        provider="OpenAI",
        model_id="gpt-4.1-mini",
        cost_tier=CostTier.ECONOMY,
        strengths=("short edits", "classification", "extraction"),
        vision=False,
        long_context=False,
        latency="low",
    ),
    CatalogEntry(
        provider="Google",
        model_id="gemini-2.5-flash",
        cost_tier=CostTier.ECONOMY,
        strengths=("vision", "long documents", "high volume"),
        vision=True,
        long_context=True,
        latency="low",
    ),
    CatalogEntry(
        provider="Anthropic",
        model_id="claude-haiku-4.5",
        cost_tier=CostTier.ECONOMY,
        strengths=("fast drafting", "extraction", "tool routing"),
        vision=True,
        long_context=True,
        latency="low",
    ),
    CatalogEntry(
        provider="OpenAI",
        model_id="gpt-4.1",
        cost_tier=CostTier.STANDARD,
        strengths=("multi-file edits", "coding", "ordinary reasoning"),
        vision=True,
        long_context=True,
        latency="balanced",
    ),
    CatalogEntry(
        provider="Anthropic",
        model_id="claude-sonnet-4.5",
        cost_tier=CostTier.STANDARD,
        strengths=("coding", "review", "multi-step tasks"),
        vision=True,
        long_context=True,
        latency="balanced",
    ),
    CatalogEntry(
        provider="Google",
        model_id="gemini-2.5-pro",
        cost_tier=CostTier.STANDARD,
        strengths=("long context", "reasoning", "vision"),
        vision=True,
        long_context=True,
        latency="balanced",
    ),
    CatalogEntry(
        provider="Anthropic",
        model_id="claude-opus-4.5",
        cost_tier=CostTier.PREMIUM,
        strengths=("hard reasoning", "long investigations"),
        vision=True,
        long_context=True,
        latency="high",
    ),
    CatalogEntry(
        provider="OpenAI",
        model_id="o3",
        cost_tier=CostTier.PREMIUM,
        strengths=("deep reasoning", "hard planning"),
        vision=True,
        long_context=True,
        latency="high",
    ),
)
