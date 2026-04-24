"""Intermediate-tier checks: identity design & detection plumbing.

The basic tier finds misconfigurations anyone can spot. Intermediate
checks expect you to understand Entra ID, Conditional Access, PIM, and
the Azure logging pipeline — the *control plane* a mature blue team
actually manages.
"""

from __future__ import annotations

from typing import Iterable

from azbluekit.checks.base import Check, Context, Finding, Severity, Tier

PRIVILEGED_GRAPH_APP_ROLES = {
    "Directory.ReadWrite.All",
    "Application.ReadWrite.All",
    "AppRoleAssignment.ReadWrite.All",
    "RoleManagement.ReadWrite.Directory",
    "User.ReadWrite.All",
    "Group.ReadWrite.All",
    "Mail.ReadWrite",
    "Files.ReadWrite.All",
}


class GlobalAdminSprawlCheck(Check):
    def __init__(self, recommended_max: int = 4) -> None:
        super().__init__(
            id="INT-IAM-001",
            title="Global Administrator count outside recommended range",
            tier=Tier.INTERMEDIATE,
            teaches=(
                "Microsoft recommends 2-4 Global Admins — at least two for "
                "break-glass availability, at most a handful to minimize "
                "blast radius. More than that and you have unmanaged "
                "privilege sprawl; fewer and a single lost FIDO key locks "
                "you out of the tenant."
            ),
            attack_techniques=("T1078.004",),
        )
        self.recommended_max = recommended_max

    def run(self, ctx: Context) -> Iterable[Finding]:
        ga = [
            u for u in ctx.client.users()
            if "Global Administrator" in (u.get("directory_roles") or [])
        ]
        count = len(ga)
        if 2 <= count <= self.recommended_max:
            return
        severity = Severity.HIGH if count > self.recommended_max else Severity.MEDIUM
        yield Finding(
            check_id=self.id,
            title=self.title,
            severity=severity,
            resource="tenant",
            detail=(
                f"{count} Global Administrator(s): "
                f"{[u['user_principal_name'] for u in ga]}"
            ),
            attack_techniques=self.attack_techniques,
            remediation=(
                "Move day-to-day admins to least-privilege roles (User Admin, "
                "Helpdesk Admin) and move the rest into PIM-eligible rather "
                "than permanent assignments."
            ),
        )


class PermanentPrivilegedRoleCheck(Check):
    HIGH_PRIV_ROLES = {"Owner", "User Access Administrator", "Contributor"}

    def __init__(self) -> None:
        super().__init__(
            id="INT-IAM-002",
            title="Privileged Azure role assigned permanently instead of via PIM",
            tier=Tier.INTERMEDIATE,
            teaches=(
                "Privileged Identity Management (PIM) lets high-impact roles "
                "be 'eligible' rather than always-active — activation "
                "requires MFA, justification, and optional approval. "
                "Permanent Owner/UAA assignments at subscription scope are a "
                "primary post-exploitation goal."
            ),
            attack_techniques=("T1098.003",),
        )

    def run(self, ctx: Context) -> Iterable[Finding]:
        for ra in ctx.client.role_assignments():
            if ra.get("role") not in self.HIGH_PRIV_ROLES:
                continue
            if ra.get("assignment_type") != "Permanent":
                continue
            if "/resourceGroups/" in ra.get("scope", ""):
                severity = Severity.MEDIUM
            else:
                severity = Severity.HIGH
            yield Finding(
                check_id=self.id,
                title=self.title,
                severity=severity,
                resource=ra["principal_name"],
                detail=(
                    f"{ra['role']} permanently granted at {ra['scope']}"
                ),
                attack_techniques=self.attack_techniques,
                remediation=(
                    "Convert to a PIM eligible assignment with activation "
                    "MFA and a short maximum duration (e.g. 4 hours)."
                ),
                evidence=ra,
            )


class ConditionalAccessCoverageCheck(Check):
    def __init__(self) -> None:
        super().__init__(
            id="INT-CA-001",
            title="Conditional Access baseline policy missing or not enforced",
            tier=Tier.INTERMEDIATE,
            teaches=(
                "A healthy tenant has at least: (1) MFA for all users, (2) "
                "block legacy authentication, (3) MFA for privileged roles, "
                "(4) device compliance or hybrid-join for admins. Policies "
                "in 'report-only' mode do not enforce — they only log."
            ),
            attack_techniques=("T1110.003", "T1078"),
        )

    def run(self, ctx: Context) -> Iterable[Finding]:
        policies = ctx.client.conditional_access_policies()
        need_mfa_all = False
        need_block_legacy = False
        for p in policies:
            state = p.get("state", "")
            controls = set(p.get("grant_controls", {}).get("built_in_controls") or [])
            includes = p.get("conditions", {}).get("users", {}).get("include", [])
            client_apps = set(p.get("conditions", {}).get("client_app_types") or [])
            if state != "enabled":
                yield Finding(
                    check_id=self.id,
                    title="Conditional Access policy not enforced",
                    severity=Severity.MEDIUM,
                    resource=p.get("display_name", p.get("id", "")),
                    detail=f"state={state}",
                    attack_techniques=self.attack_techniques,
                    remediation="Move policy from report-only to Enabled after validation.",
                )
            if state == "enabled" and "All" in includes and "mfa" in controls:
                need_mfa_all = True
            if state == "enabled" and "block" in controls and client_apps & {"exchangeActiveSync", "other"}:
                need_block_legacy = True

        if not need_mfa_all:
            yield Finding(
                check_id=self.id,
                title="No enforced MFA-for-all-users policy",
                severity=Severity.HIGH,
                resource="tenant",
                detail="No enabled Conditional Access policy requires MFA for all users.",
                attack_techniques=self.attack_techniques,
                remediation="Create and enable a CA policy: Users=All, Cloud apps=All, Grant=Require MFA.",
            )
        if not need_block_legacy:
            yield Finding(
                check_id=self.id,
                title="Legacy authentication not blocked",
                severity=Severity.HIGH,
                resource="tenant",
                detail="Legacy protocols (IMAP/POP/SMTP AUTH/EAS basic) bypass MFA.",
                attack_techniques=self.attack_techniques,
                remediation="Enable a CA policy that blocks legacy client app types.",
            )


class ServicePrincipalPermissionsCheck(Check):
    def __init__(self) -> None:
        super().__init__(
            id="INT-SP-001",
            title="Service principal holds tier-0 Microsoft Graph app role",
            tier=Tier.INTERMEDIATE,
            teaches=(
                "App roles like Directory.ReadWrite.All or "
                "RoleManagement.ReadWrite.Directory grant a non-interactive "
                "identity Global-Admin-equivalent powers without MFA or "
                "device checks. These are the top post-exploitation pivots "
                "(see Midnight Blizzard / SolarWinds)."
            ),
            attack_techniques=("T1098.001", "T1550.001"),
        )

    def run(self, ctx: Context) -> Iterable[Finding]:
        for sp in ctx.client.service_principals():
            dangerous = set(sp.get("graph_app_roles") or []) & PRIVILEGED_GRAPH_APP_ROLES
            if not dangerous:
                continue
            yield Finding(
                check_id=self.id,
                title=self.title,
                severity=Severity.CRITICAL,
                resource=sp["display_name"],
                detail=f"Holds tier-0 Graph roles: {sorted(dangerous)}",
                attack_techniques=self.attack_techniques,
                remediation=(
                    "Replace with the least-privileged scoped role, or "
                    "require Workload Identity Federation + CA for workload "
                    "identities."
                ),
                evidence={"owners": sp.get("owners", []), "roles": list(dangerous)},
            )


class StaleServicePrincipalCredentialCheck(Check):
    def __init__(self) -> None:
        super().__init__(
            id="INT-SP-002",
            title="Service principal has expired or orphaned credential",
            tier=Tier.INTERMEDIATE,
            teaches=(
                "Expired credentials left on the SP indicate weak lifecycle "
                "hygiene. A SP with no owner cannot have its credentials "
                "rotated by a human — and any Global Admin can silently add "
                "a new secret."
            ),
            attack_techniques=("T1098.001",),
        )

    def run(self, ctx: Context) -> Iterable[Finding]:
        from datetime import datetime, timezone
        now = datetime.now(timezone.utc)
        for sp in ctx.client.service_principals():
            if not sp.get("owners"):
                yield Finding(
                    check_id=self.id,
                    title="Service principal has no owner",
                    severity=Severity.MEDIUM,
                    resource=sp["display_name"],
                    detail="Ownerless SP cannot be governed.",
                    attack_techniques=self.attack_techniques,
                    remediation="Assign at least two human owners or retire the SP.",
                )
            expired = []
            for cred in sp.get("credentials", []):
                end = cred.get("end_date")
                if not end:
                    continue
                end_dt = datetime.fromisoformat(end.replace("Z", "+00:00"))
                if end_dt < now:
                    expired.append(end)
            if expired:
                yield Finding(
                    check_id=self.id,
                    title="Expired credential still attached to SP",
                    severity=Severity.LOW,
                    resource=sp["display_name"],
                    detail=f"Expired credentials: {expired}",
                    attack_techniques=self.attack_techniques,
                    remediation="Remove expired secrets/certs to keep the credential surface minimal.",
                )


class DiagnosticSettingsCoverageCheck(Check):
    def __init__(self) -> None:
        super().__init__(
            id="INT-LOG-001",
            title="Diagnostic data not routed to Log Analytics",
            tier=Tier.INTERMEDIATE,
            teaches=(
                "You can't hunt what you can't see. Entra ID sign-in and "
                "audit logs have a 30-day retention by default; Key Vault "
                "audit events disappear entirely unless diagnostic settings "
                "forward them to a workspace. Sentinel rules depend on "
                "these tables."
            ),
            attack_techniques=("T1562.008",),
        )

    def run(self, ctx: Context) -> Iterable[Finding]:
        ds = ctx.client.diagnostic_settings()
        entra = ds.get("entra_id", {})
        for key, label in [
            ("signin_logs_to_law", "Entra sign-in logs"),
            ("audit_logs_to_law", "Entra audit logs"),
            ("provisioning_logs_to_law", "Entra provisioning logs"),
            ("risky_users_to_law", "Entra risky users"),
        ]:
            if not entra.get(key):
                yield Finding(
                    check_id=self.id,
                    title=f"{label} not forwarded to Log Analytics",
                    severity=Severity.MEDIUM,
                    resource="Entra ID",
                    detail=f"{key}=false",
                    attack_techniques=self.attack_techniques,
                    remediation="Configure Entra Diagnostic Settings to export to the security workspace.",
                )
        for kv, cfg in ds.get("key_vaults", {}).items():
            if not cfg.get("audit_event_to_law"):
                yield Finding(
                    check_id=self.id,
                    title="Key Vault AuditEvent logs not forwarded",
                    severity=Severity.MEDIUM,
                    resource=kv,
                    detail="Diagnostic category 'AuditEvent' not routed.",
                    attack_techniques=self.attack_techniques,
                    remediation="Add a diagnostic setting sending AuditEvent to the security workspace.",
                )


class DefenderHighSeverityCheck(Check):
    def __init__(self) -> None:
        super().__init__(
            id="INT-DEF-001",
            title="Unresolved high-severity Defender for Cloud alert",
            tier=Tier.INTERMEDIATE,
            teaches=(
                "Defender for Cloud alerts represent confirmed or suspected "
                "attacker behavior. High-severity alerts that sit in 'Active' "
                "state for more than a day indicate a missing on-call "
                "rotation or an alerting gap — the adversary keeps going "
                "while nobody looks."
            ),
            attack_techniques=("T1078", "T1059"),
        )

    def run(self, ctx: Context) -> Iterable[Finding]:
        for alert in ctx.client.defender_alerts():
            if alert.get("severity") != "High" or alert.get("status") == "Resolved":
                continue
            yield Finding(
                check_id=self.id,
                title=alert.get("display_name", self.title),
                severity=Severity.HIGH,
                resource=alert.get("resource", "unknown"),
                detail=alert.get("description", ""),
                attack_techniques=tuple(alert.get("attack_techniques") or self.attack_techniques),
                remediation="Triage through Defender for Cloud / Sentinel incident workflow.",
                evidence=alert,
            )


INTERMEDIATE_CHECKS: list[Check] = [
    GlobalAdminSprawlCheck(),
    PermanentPrivilegedRoleCheck(),
    ConditionalAccessCoverageCheck(),
    ServicePrincipalPermissionsCheck(),
    StaleServicePrincipalCredentialCheck(),
    DiagnosticSettingsCoverageCheck(),
    DefenderHighSeverityCheck(),
]
