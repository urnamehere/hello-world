"""Tiered blue-team checks."""

from azbluekit.checks.base import Check, Context, Finding, Severity, Tier
from azbluekit.checks.basic import BASIC_CHECKS
from azbluekit.checks.intermediate import INTERMEDIATE_CHECKS
from azbluekit.checks.expert import EXPERT_CHECKS

ALL_CHECKS: list[Check] = [*BASIC_CHECKS, *INTERMEDIATE_CHECKS, *EXPERT_CHECKS]


def checks_for(tier: Tier | str) -> list[Check]:
    if tier == "all":
        return ALL_CHECKS
    tier = Tier(tier)
    return [c for c in ALL_CHECKS if c.tier is tier]


__all__ = [
    "ALL_CHECKS",
    "BASIC_CHECKS",
    "INTERMEDIATE_CHECKS",
    "EXPERT_CHECKS",
    "Check",
    "Context",
    "Finding",
    "Severity",
    "Tier",
    "checks_for",
]
