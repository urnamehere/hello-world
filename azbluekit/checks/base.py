"""Core primitives shared by every check."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Tier(str, Enum):
    BASIC = "basic"
    INTERMEDIATE = "intermediate"
    EXPERT = "expert"


@dataclass
class Finding:
    check_id: str
    title: str
    severity: Severity
    resource: str
    detail: str
    attack_techniques: tuple[str, ...] = ()
    remediation: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "check_id": self.check_id,
            "title": self.title,
            "severity": self.severity.value,
            "resource": self.resource,
            "detail": self.detail,
            "attack_techniques": list(self.attack_techniques),
            "remediation": self.remediation,
            "evidence": self.evidence,
        }


@dataclass
class Check:
    """A named unit of blue-team work.

    Subclasses override ``run`` to yield ``Finding`` objects. The ``teaches``
    field is the one-paragraph lesson surfaced by the CLI and notebooks so
    the tool doubles as study material.
    """

    id: str
    title: str
    tier: Tier
    teaches: str
    attack_techniques: tuple[str, ...] = ()

    def run(self, ctx: "Context") -> Iterable[Finding]:  # pragma: no cover - abstract
        raise NotImplementedError


@dataclass
class Context:
    """Execution context handed to every check.

    ``client`` is either a live Azure SDK facade or a mock one — checks
    never know or care which. ``subscription_id`` is informational only
    (used for resource naming in findings).
    """

    client: Any
    subscription_id: str = "mock-subscription"
    tenant_id: str = "mock-tenant"
