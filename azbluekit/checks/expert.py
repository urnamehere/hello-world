"""Expert-tier checks: threat hunting & correlation.

These checks operate on sign-in and audit event streams the way a SOC
analyst would query Log Analytics with KQL. The algorithms here are the
plain-Python equivalent of the ``.kql`` files shipped under
``azbluekit/kql/`` — good for learning and for offline analysis, while
the KQL files are what you'd actually run in Sentinel.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Iterable

from azbluekit.checks.base import Check, Context, Finding, Severity, Tier

RISKY_OAUTH_SCOPES = {
    "Mail.Read", "Mail.ReadWrite", "Mail.Send",
    "Files.Read.All", "Files.ReadWrite.All",
    "offline_access",
    "Directory.Read.All", "Directory.ReadWrite.All",
    "User.Read.All",
}


def _parse_ts(raw: str) -> datetime:
    return datetime.fromisoformat(raw.replace("Z", "+00:00"))


class ImpossibleTravelCheck(Check):
    def __init__(self, window_minutes: int = 60) -> None:
        super().__init__(
            id="EXP-HUNT-001",
            title="Impossible travel between sign-ins",
            tier=Tier.EXPERT,
            teaches=(
                "The same principal authenticating from two countries "
                "inside a window smaller than any realistic flight time is "
                "a near-certain indicator of session hijack, token theft, "
                "or a shared credential. This check is the Python twin of "
                "kql/impossible_travel.kql."
            ),
            attack_techniques=("T1078.004",),
        )
        self.window = timedelta(minutes=window_minutes)

    def run(self, ctx: Context) -> Iterable[Finding]:
        per_user: dict[str, list[dict]] = defaultdict(list)
        for entry in ctx.client.signin_logs():
            if entry.get("status") != "Success":
                continue
            per_user[entry["user_principal_name"]].append(entry)

        for upn, events in per_user.items():
            events.sort(key=lambda e: _parse_ts(e["created"]))
            for prev, curr in zip(events, events[1:]):
                prev_country = (prev.get("location") or "").split(",")[-1].strip()
                curr_country = (curr.get("location") or "").split(",")[-1].strip()
                if not prev_country or not curr_country or prev_country == curr_country:
                    continue
                delta = _parse_ts(curr["created"]) - _parse_ts(prev["created"])
                if delta <= self.window:
                    yield Finding(
                        check_id=self.id,
                        title=self.title,
                        severity=Severity.HIGH,
                        resource=upn,
                        detail=(
                            f"{prev['location']} -> {curr['location']} in "
                            f"{int(delta.total_seconds() // 60)} min"
                        ),
                        attack_techniques=self.attack_techniques,
                        remediation=(
                            "Revoke sessions (Graph revokeSignInSessions), "
                            "force password reset, require MFA re-registration, "
                            "and investigate token theft vectors."
                        ),
                        evidence={"prev": prev, "curr": curr},
                    )


class PasswordSprayCheck(Check):
    def __init__(self, min_victims: int = 3, window_minutes: int = 10) -> None:
        super().__init__(
            id="EXP-HUNT-002",
            title="Password spray pattern from a single source IP",
            tier=Tier.EXPERT,
            teaches=(
                "A spray pivots on the *attacker's* IP, not the victim. "
                "Per-account rules miss it because each user only sees one "
                "or two failures. Correlate by source IP with a distinct "
                "user count threshold."
            ),
            attack_techniques=("T1110.003",),
        )
        self.min_victims = min_victims
        self.window = timedelta(minutes=window_minutes)

    def run(self, ctx: Context) -> Iterable[Finding]:
        per_ip: dict[str, list[dict]] = defaultdict(list)
        for entry in ctx.client.signin_logs():
            if entry.get("status") != "Failure":
                continue
            per_ip[entry.get("ip_address", "")].append(entry)
        for ip, events in per_ip.items():
            if not ip:
                continue
            events.sort(key=lambda e: _parse_ts(e["created"]))
            # sliding window
            start = 0
            for end in range(len(events)):
                while _parse_ts(events[end]["created"]) - _parse_ts(events[start]["created"]) > self.window:
                    start += 1
                window = events[start : end + 1]
                victims = {e["user_principal_name"] for e in window}
                if len(victims) >= self.min_victims:
                    yield Finding(
                        check_id=self.id,
                        title=self.title,
                        severity=Severity.HIGH,
                        resource=ip,
                        detail=(
                            f"{len(victims)} distinct users failed auth from "
                            f"{ip} within {self.window}"
                        ),
                        attack_techniques=self.attack_techniques,
                        remediation=(
                            "Block the source in Conditional Access named "
                            "locations; enable smart lockout; enable "
                            "Microsoft Entra ID Protection sign-in risk "
                            "policy."
                        ),
                        evidence={"users": sorted(victims)},
                    )
                    break  # one finding per IP is enough


class ConsentPhishingCheck(Check):
    def __init__(self) -> None:
        super().__init__(
            id="EXP-HUNT-003",
            title="Consent granted to app with high-risk OAuth scopes",
            tier=Tier.EXPERT,
            teaches=(
                "Consent phishing ('illicit consent grant') lets the "
                "attacker skip password theft entirely. A lure redirects "
                "the user to a real Microsoft consent page for a malicious "
                "multi-tenant app. If they click accept, the SP holds "
                "Mail.Read + offline_access and exfils at will."
            ),
            attack_techniques=("T1550.001",),
        )

    def run(self, ctx: Context) -> Iterable[Finding]:
        for event in ctx.client.audit_logs():
            if event.get("activity") != "Consent to application":
                continue
            details = event.get("additional_details") or {}
            scopes = set((details.get("permissions") or "").split())
            risky = scopes & RISKY_OAUTH_SCOPES
            if not risky:
                continue
            app_name = next(
                (t["display_name"] for t in event.get("target_resources", [])
                 if t.get("type") == "ServicePrincipal"),
                "unknown-app",
            )
            yield Finding(
                check_id=self.id,
                title=self.title,
                severity=Severity.HIGH,
                resource=f"{event.get('initiated_by')} -> {app_name}",
                detail=f"Granted scopes: {sorted(risky)}",
                attack_techniques=self.attack_techniques,
                remediation=(
                    "Revoke the grant (Remove-MgOauth2PermissionGrant), "
                    "disable the SP, require admin consent workflow for "
                    "future apps, and review Mail/Files access logs for "
                    "the victim since the grant time."
                ),
                evidence=event,
            )


class SuspiciousInboxRuleCheck(Check):
    def __init__(self) -> None:
        super().__init__(
            id="EXP-HUNT-004",
            title="Inbox rule forwards or hides mail",
            tier=Tier.EXPERT,
            teaches=(
                "The Nigerian prince era ended; modern BEC persists by "
                "creating an inbox rule that forwards invoices to the "
                "attacker and quietly moves replies to RSS Feeds so the "
                "victim never notices the thread."
            ),
            attack_techniques=("T1564.008",),
        )

    def run(self, ctx: Context) -> Iterable[Finding]:
        HIDING_FOLDERS = {"RSS Feeds", "RSS Subscriptions", "Deleted Items", "Archive"}
        for event in ctx.client.audit_logs():
            if event.get("activity") not in {"Update inbox rule", "New inbox rule"}:
                continue
            details = event.get("additional_details") or {}
            forward = details.get("forward_to")
            folder = details.get("move_to_folder")
            reasons = []
            if forward:
                reasons.append(f"forwards to {forward}")
            if folder in HIDING_FOLDERS:
                reasons.append(f"moves messages to {folder}")
            if details.get("mark_as_read"):
                reasons.append("marks as read automatically")
            if not reasons:
                continue
            yield Finding(
                check_id=self.id,
                title=self.title,
                severity=Severity.HIGH,
                resource=event.get("initiated_by", "unknown"),
                detail="; ".join(reasons),
                attack_techniques=self.attack_techniques,
                remediation=(
                    "Disable the rule, rotate credentials, revoke sessions, "
                    "and block external auto-forward tenant-wide via remote "
                    "domain settings."
                ),
                evidence=event,
            )


class AttackPathCheck(Check):
    """Correlate identity, role, credential, and data exposure to surface
    the single highest-impact attack path in the tenant."""

    def __init__(self) -> None:
        super().__init__(
            id="EXP-PATH-001",
            title="End-to-end attack path from exposed service to data",
            tier=Tier.EXPERT,
            teaches=(
                "Individual findings undersell risk. Expert blue teaming "
                "is about composition: a public storage account isn't "
                "scary on its own, but the same SP that owns it also holds "
                "Directory.ReadWrite.All *and* has an expired owner — that "
                "is an attack path. This check walks principals → "
                "privileges → data and prints the worst chain it finds."
            ),
            attack_techniques=("T1078", "T1098", "T1530"),
        )

    def run(self, ctx: Context) -> Iterable[Finding]:
        sps = {sp["id"]: sp for sp in ctx.client.service_principals()}
        role_assignments = ctx.client.role_assignments()
        storage = ctx.client.storage_accounts()

        risky_sps = []
        for sp in sps.values():
            tier0 = set(sp.get("graph_app_roles") or []) & {
                "Directory.ReadWrite.All",
                "RoleManagement.ReadWrite.Directory",
                "Application.ReadWrite.All",
            }
            if tier0:
                risky_sps.append((sp, tier0))

        for sp, tier0 in risky_sps:
            sub_owner = [
                ra for ra in role_assignments
                if ra.get("principal_id") == sp["id"]
                and ra.get("role") == "Owner"
                and "/resourceGroups/" not in ra.get("scope", "")
            ]
            public_storage = [
                s for s in storage if s.get("allow_blob_public_access")
            ]
            if sub_owner and public_storage:
                yield Finding(
                    check_id=self.id,
                    title=self.title,
                    severity=Severity.CRITICAL,
                    resource=sp["display_name"],
                    detail=(
                        f"SP {sp['display_name']} holds tier-0 Graph roles "
                        f"{sorted(tier0)}, is subscription Owner, and the "
                        f"subscription contains {len(public_storage)} "
                        "publicly-accessible storage account(s)."
                    ),
                    attack_techniques=self.attack_techniques,
                    remediation=(
                        "Break at least one link in the chain today: remove "
                        "the tier-0 Graph role OR remove the Owner "
                        "assignment OR lock down the storage account(s). "
                        "Rotate the SP's credentials in case of prior abuse."
                    ),
                    evidence={
                        "graph_roles": sorted(tier0),
                        "owner_assignments": sub_owner,
                        "public_storage": [s["name"] for s in public_storage],
                    },
                )


EXPERT_CHECKS: list[Check] = [
    ImpossibleTravelCheck(),
    PasswordSprayCheck(),
    ConsentPhishingCheck(),
    SuspiciousInboxRuleCheck(),
    AttackPathCheck(),
]
