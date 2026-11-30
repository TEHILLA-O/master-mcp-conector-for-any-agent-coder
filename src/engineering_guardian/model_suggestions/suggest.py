"""Rule-based model selection. Keyword order follows orchestration/classify.py."""

from engineering_guardian.model_suggestions.catalog import CATALOG, CatalogEntry
from engineering_guardian.models.contracts import (
    ModelTierGroup,
    PolicyReference,
    SuggestedModel,
    SuggestModelsRequest,
    SuggestModelsResult,
)
from engineering_guardian.models.enums import CostTier, LatencyPreference
from engineering_guardian.policies.version import POLICY_VERSION

POLICY_ID = "general.model-cost-authorization"
_FAMILY = "general"
_TIER_ORDER = (CostTier.ECONOMY, CostTier.STANDARD, CostTier.PREMIUM)
_TIER_RANK = {tier: index for index, tier in enumerate(_TIER_ORDER)}

_VISION = ("image", "screenshot", "vision", "diagram", "photo", "ocr", "picture")
_LONG = (
    "long context",
    "entire repository",
    "whole repository",
    "large document",
    "book-length",
    "many files",
    "full codebase",
)
_HARD = (
    "architecture",
    "formal proof",
    "distributed system",
    "migration plan",
    "security review",
    "novel algorithm",
)
_SIMPLE = (
    "typo",
    "rename",
    "format",
    "classify",
    "extract",
    "summarize",
    "summary",
    "lint",
    "spell",
)
_CODE = ("implement", "code", "bug", "refactor", "function", "test", "fix")

_ROUTINE = frozenset({"routine", "general", "vision", "long-context"})


def _has(text: str, words: tuple[str, ...]) -> bool:
    return any(word in text for word in words)


def classify_model_task(description: str, *, needs_vision: bool, needs_long_context: bool) -> str:
    text = description.casefold()
    vision = needs_vision or _has(text, _VISION)
    long_context = needs_long_context or _has(text, _LONG)
    hard = _has(text, _HARD)
    if vision and hard:
        return "vision-reasoning"
    if vision:
        return "vision"
    if long_context:
        return "long-context"
    if hard:
        return "deep-reasoning"
    if _has(text, _SIMPLE):
        return "routine"
    if _has(text, _CODE):
        return "implementation"
    return "general"


def adequate_tier(task_class: str) -> CostTier:
    """Cheapest tier that can meet the bar. Premium is never adequate by default."""

    if task_class in _ROUTINE:
        return CostTier.ECONOMY
    return CostTier.STANDARD


def suggest_models(request: SuggestModelsRequest) -> SuggestModelsResult:
    task_class = classify_model_task(
        request.task_description,
        needs_vision=request.needs_vision,
        needs_long_context=request.needs_long_context,
    )
    text = request.task_description.casefold()
    vision_required = request.needs_vision or _has(text, _VISION)
    long_required = request.needs_long_context or _has(text, _LONG)
    cap = request.max_cost_tier or CostTier.PREMIUM
    target = adequate_tier(task_class)
    limitations = ["No provider was contacted. Tiers are relative labels and need periodic review."]
    if _TIER_RANK[cap] < _TIER_RANK[target]:
        limitations.append(
            f"The quality bar for a {task_class} task is the {target.value} tier. "
            f"max_cost_tier keeps the suggestion at {cap.value}."
        )
        target = cap

    pool = [entry for entry in CATALOG if _TIER_RANK[entry.cost_tier] <= _TIER_RANK[cap]]
    fitting = [entry for entry in pool if _fits(entry, vision_required, long_required)]
    fitting_default = [entry for entry in fitting if entry.cost_tier is not CostTier.PREMIUM]
    if fitting_default:
        shown = fitting
    else:
        shown = pool
        if vision_required:
            limitations.append(
                "No non-premium catalog model inside the cost cap advertises vision. "
                "The list stays inside the cap instead of defaulting to premium."
            )
        if long_required:
            limitations.append(
                "No non-premium catalog model inside the cost cap advertises long context. "
                "The list stays inside the cap instead of defaulting to premium."
            )

    groups = _groups(shown, task_class)
    recommended_entry = _recommend(shown, target, request.latency_preference)
    recommended = _to_model(recommended_entry, task_class)
    return SuggestModelsResult(
        task_class=task_class,
        groups=groups,
        recommended=recommended,
        requires_authorization=recommended.requires_authorization,
        caller_note=(
            "The caller chooses the model. This suggestion is not authorization to spend. "
            f"Policy {POLICY_ID} requires explicit authorization before a premium or high-cost tier."
        ),
        policy=PolicyReference(
            id=POLICY_ID,
            family=_FAMILY,
            version=POLICY_VERSION,
            summary=(
                "Classify the task, prefer the cheapest adequate tier, "
                "and authorize a premium model before use."
            ),
        ),
        limitations=limitations,
    )


def _fits(entry: CatalogEntry, vision_required: bool, long_required: bool) -> bool:
    if vision_required and not entry.vision:
        return False
    return not (long_required and not entry.long_context)


def _groups(entries: list[CatalogEntry], task_class: str) -> list[ModelTierGroup]:
    groups: list[ModelTierGroup] = []
    for tier in _TIER_ORDER:
        models = [_to_model(entry, task_class) for entry in entries if entry.cost_tier is tier]
        if models:
            groups.append(ModelTierGroup(tier=tier, models=models))
    return groups


def _recommend(
    entries: list[CatalogEntry], target: CostTier, preference: LatencyPreference
) -> CatalogEntry:
    """Pick inside the target tier. Premium is never the default."""

    non_premium = [entry for entry in entries if entry.cost_tier is not CostTier.PREMIUM]
    if not non_premium:
        non_premium = [entry for entry in CATALOG if entry.cost_tier is not CostTier.PREMIUM]
    ceiling: CostTier = target if target is not CostTier.PREMIUM else CostTier.STANDARD
    exact = [entry for entry in non_premium if entry.cost_tier is ceiling]
    if exact:
        pool = exact
    else:
        lower = [
            entry for entry in non_premium if _TIER_RANK[entry.cost_tier] < _TIER_RANK[ceiling]
        ]
        source = lower or non_premium
        best_rank = max(_TIER_RANK[entry.cost_tier] for entry in source)
        pool = [entry for entry in source if _TIER_RANK[entry.cost_tier] == best_rank]
    return min(pool, key=lambda entry: _sort_key(entry, preference))


def _sort_key(entry: CatalogEntry, preference: LatencyPreference) -> tuple[int, str, str]:
    if preference is LatencyPreference.LOW:
        latency_rank = 0 if entry.latency == "low" else 1
    elif preference is LatencyPreference.QUALITY:
        latency_rank = 0 if entry.latency != "low" else 1
    else:
        latency_rank = 0
    return (latency_rank, entry.provider, entry.model_id)


def _to_model(entry: CatalogEntry, task_class: str) -> SuggestedModel:
    lead = entry.strengths[0]
    return SuggestedModel(
        provider=entry.provider,
        model_id=entry.model_id,
        cost_tier=entry.cost_tier,
        strengths=list(entry.strengths),
        reason=(
            f"Fits the {task_class} task at the {entry.cost_tier.value} tier because it is used for {lead}."
        ),
        requires_authorization=entry.cost_tier is CostTier.PREMIUM,
    )
