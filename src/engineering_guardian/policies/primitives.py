"""Shared rule: use primitives when needed.

Apply the rule where a primitive already fits. A purpose-built control is
appropriate where no primitive fits, or the project has none.
"""

PRIMITIVES_RULE = (
    "Use primitives when needed: when building UI or code, reach for an existing primitive "
    "that fits (an accessible UI primitive such as Radix or another headless or base component, "
    "a design-system primitive, or a language or framework built-in) instead of hand-rolling a "
    "custom version. Apply this where a primitive fits, including when the project already has one. "
    "Where no primitive fits, a purpose-built control is appropriate."
)
