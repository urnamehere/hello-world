"""End-to-end tests: every tier must produce findings against fixtures."""

from __future__ import annotations

import pytest

from azbluekit.auth import build_client
from azbluekit.checks import ALL_CHECKS, checks_for
from azbluekit.checks.base import Context, Severity, Tier


@pytest.fixture
def ctx() -> Context:
    return Context(client=build_client(mock=True, subscription_id="mock-sub"))


def _findings_for(tier: Tier, ctx: Context):
    out = []
    for c in checks_for(tier):
        out.extend(c.run(ctx))
    return out


def test_basic_tier_fires(ctx: Context) -> None:
    findings = _findings_for(Tier.BASIC, ctx)
    assert findings, "Basic tier should produce findings against the insecure fixtures"
    ids = {f.check_id for f in findings}
    for expected in {"BASIC-STG-001", "BASIC-NET-001", "BASIC-IAM-001", "BASIC-IAM-002", "BASIC-KV-001"}:
        assert expected in ids, f"expected {expected} among {ids}"


def test_intermediate_tier_fires(ctx: Context) -> None:
    findings = _findings_for(Tier.INTERMEDIATE, ctx)
    ids = {f.check_id for f in findings}
    assert "INT-IAM-001" in ids            # global admin sprawl (fixture has 4 GAs, one of which is dormant)
    assert "INT-SP-001" in ids             # tier-0 graph role
    assert "INT-CA-001" in ids             # CA gaps
    assert "INT-DEF-001" in ids            # unresolved high-sev defender alerts


def test_expert_tier_fires(ctx: Context) -> None:
    findings = _findings_for(Tier.EXPERT, ctx)
    ids = {f.check_id for f in findings}
    assert "EXP-HUNT-001" in ids           # impossible travel (henry)
    assert "EXP-HUNT-003" in ids           # consent phishing (fax-o-matic)
    assert "EXP-HUNT-004" in ids           # suspicious inbox rule (frank)
    assert "EXP-PATH-001" in ids           # full attack path


def test_critical_findings_present(ctx: Context) -> None:
    findings = []
    for c in ALL_CHECKS:
        findings.extend(c.run(ctx))
    assert any(f.severity is Severity.CRITICAL for f in findings), \
        "fixtures are tuned to always produce at least one CRITICAL finding"


def test_kql_library_loads() -> None:
    from azbluekit import kql
    names = kql.list_queries()
    assert "impossible_travel" in names
    text = kql.load("impossible_travel")
    assert "SigninLogs" in text


def test_every_check_has_teaching_copy() -> None:
    for c in ALL_CHECKS:
        assert c.teaches and len(c.teaches) > 50, f"{c.id} has no teaching copy"
