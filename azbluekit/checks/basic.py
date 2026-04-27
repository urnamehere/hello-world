"""Basic-tier checks: posture & hygiene.

These are all read-only Resource Manager / Graph queries. They answer the
question "what obvious doors did we leave open?" — the first thing a blue
teamer learns to audit and the first thing an attacker scans for.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Iterable

from azbluekit.checks.base import Check, Context, Finding, Severity, Tier

_RISKY_PORTS = {
    "22": "SSH",
    "3389": "RDP",
    "3306": "MySQL",
    "1433": "MSSQL",
    "5432": "PostgreSQL",
    "6379": "Redis",
    "27017": "MongoDB",
    "9200": "Elasticsearch",
}

_INTERNET_SOURCES = {"*", "0.0.0.0/0", "internet", "any"}


def _is_internet_source(src: str) -> bool:
    return src.strip().lower() in _INTERNET_SOURCES


def _port_in_range(port: str, rng: str) -> bool:
    if rng == "*":
        return True
    for chunk in rng.split(","):
        chunk = chunk.strip()
        if "-" in chunk:
            lo, hi = chunk.split("-", 1)
            if lo.isdigit() and hi.isdigit() and int(lo) <= int(port) <= int(hi):
                return True
        elif chunk == port:
            return True
    return False


class PublicStorageCheck(Check):
    def __init__(self) -> None:
        super().__init__(
            id="BASIC-STG-001",
            title="Storage account allows public blob access",
            tier=Tier.BASIC,
            teaches=(
                "Public blob access is the #1 source of Azure data leaks. "
                "When 'allow blob public access' is on, any container marked "
                "'blob' or 'container' is reachable anonymously from the "
                "internet. Disable it at the account level for defense in depth."
            ),
            attack_techniques=("T1530",),
        )

    def run(self, ctx: Context) -> Iterable[Finding]:
        for acct in ctx.client.storage_accounts():
            if not acct.get("allow_blob_public_access"):
                continue
            public_containers = [
                c["name"] for c in acct.get("containers", [])
                if c.get("public_access") in {"blob", "container"}
            ]
            yield Finding(
                check_id=self.id,
                title=self.title,
                severity=Severity.HIGH if public_containers else Severity.MEDIUM,
                resource=f"{acct['resource_group']}/{acct['name']}",
                detail=(
                    f"Account permits public blob access. "
                    f"Exposed containers: {public_containers or 'none yet'}"
                ),
                attack_techniques=self.attack_techniques,
                remediation=(
                    "Set allowBlobPublicAccess=false on the storage account "
                    "and flip container public access to 'None'."
                ),
                evidence={"containers": acct.get("containers", [])},
            )


class StorageTlsCheck(Check):
    def __init__(self) -> None:
        super().__init__(
            id="BASIC-STG-002",
            title="Storage account accepts TLS < 1.2",
            tier=Tier.BASIC,
            teaches=(
                "TLS 1.0/1.1 have known weaknesses and fall out of PCI/HIPAA "
                "scope. Azure has enforced TLS 1.2 as the default for new "
                "accounts since 2020 — older accounts must be upgraded."
            ),
            attack_techniques=("T1040",),
        )

    def run(self, ctx: Context) -> Iterable[Finding]:
        for acct in ctx.client.storage_accounts():
            tls = acct.get("minimum_tls_version", "TLS1_2")
            if tls in {"TLS1_0", "TLS1_1"}:
                yield Finding(
                    check_id=self.id,
                    title=self.title,
                    severity=Severity.MEDIUM,
                    resource=f"{acct['resource_group']}/{acct['name']}",
                    detail=f"minimum_tls_version={tls}",
                    attack_techniques=self.attack_techniques,
                    remediation="Set minimumTlsVersion to TLS1_2.",
                )


class NsgWideOpenCheck(Check):
    def __init__(self) -> None:
        super().__init__(
            id="BASIC-NET-001",
            title="NSG rule exposes management port to the internet",
            tier=Tier.BASIC,
            teaches=(
                "SSH (22) and RDP (3389) reachable from 0.0.0.0/0 are the "
                "most common initial access vector on Azure. Shodan indexes "
                "them in minutes. Use Bastion, Just-In-Time access, or a "
                "VPN instead."
            ),
            attack_techniques=("T1190", "T1133"),
        )

    def run(self, ctx: Context) -> Iterable[Finding]:
        for nsg in ctx.client.network_security_groups():
            for rule in nsg.get("rules", []):
                if rule.get("direction") != "Inbound" or rule.get("access") != "Allow":
                    continue
                if not _is_internet_source(str(rule.get("source", ""))):
                    continue
                port_range = str(rule.get("destination_port_range", ""))
                for port, name in _RISKY_PORTS.items():
                    if _port_in_range(port, port_range):
                        yield Finding(
                            check_id=self.id,
                            title=self.title,
                            severity=Severity.CRITICAL if port in {"22", "3389"} else Severity.HIGH,
                            resource=f"{nsg['resource_group']}/{nsg['name']}/{rule['name']}",
                            detail=(
                                f"{name}/{port} open to {rule['source']} "
                                f"(rule priority {rule.get('priority')})"
                            ),
                            attack_techniques=self.attack_techniques,
                            remediation=(
                                "Restrict source to corporate CIDR, deploy "
                                "Azure Bastion, or enable Just-In-Time VM "
                                "access via Defender for Servers."
                            ),
                            evidence=rule,
                        )


class StaleGuestCheck(Check):
    def __init__(self, stale_days: int = 90) -> None:
        super().__init__(
            id="BASIC-IAM-001",
            title="Guest user has not signed in recently",
            tier=Tier.BASIC,
            teaches=(
                "Guest accounts accumulate silently — contractors, auditors, "
                "vendors. A dormant guest with stale MFA is an easy account "
                "takeover target. Review and disable guests inactive beyond "
                "your retention policy."
            ),
            attack_techniques=("T1078.004",),
        )
        self.stale_days = stale_days

    def run(self, ctx: Context) -> Iterable[Finding]:
        cutoff = datetime.now(timezone.utc) - timedelta(days=self.stale_days)
        for user in ctx.client.users():
            if user.get("user_type") != "Guest":
                continue
            last = user.get("last_sign_in")
            if not last:
                continue
            last_dt = datetime.fromisoformat(last.replace("Z", "+00:00"))
            if last_dt < cutoff:
                yield Finding(
                    check_id=self.id,
                    title=self.title,
                    severity=Severity.MEDIUM,
                    resource=user["user_principal_name"],
                    detail=f"Last sign-in {last} (>{self.stale_days}d ago)",
                    attack_techniques=self.attack_techniques,
                    remediation=(
                        "Disable the account or remove the guest invitation. "
                        "Automate with Entra ID access reviews."
                    ),
                )


class MfaRegistrationCheck(Check):
    def __init__(self) -> None:
        super().__init__(
            id="BASIC-IAM-002",
            title="Enabled user has not registered MFA",
            tier=Tier.BASIC,
            teaches=(
                "Microsoft reports that MFA blocks over 99% of account "
                "compromise attempts. Users without registered MFA methods "
                "cannot satisfy Conditional Access prompts and are the "
                "softest targets in the tenant."
            ),
            attack_techniques=("T1110", "T1078"),
        )

    def run(self, ctx: Context) -> Iterable[Finding]:
        for user in ctx.client.users():
            if not user.get("account_enabled"):
                continue
            if user.get("mfa_registered"):
                continue
            severity = Severity.HIGH if user.get("directory_roles") else Severity.MEDIUM
            yield Finding(
                check_id=self.id,
                title=self.title,
                severity=severity,
                resource=user["user_principal_name"],
                detail=(
                    "User has no registered MFA methods"
                    + (f" and holds roles {user['directory_roles']}" if user.get("directory_roles") else "")
                ),
                attack_techniques=self.attack_techniques,
                remediation=(
                    "Enforce Security Defaults or a Conditional Access policy "
                    "requiring MFA registration and sign-in."
                ),
            )


class KeyVaultSoftDeleteCheck(Check):
    def __init__(self) -> None:
        super().__init__(
            id="BASIC-KV-001",
            title="Key Vault lacks soft-delete or purge protection",
            tier=Tier.BASIC,
            teaches=(
                "Without soft-delete, a compromised Contributor can destroy "
                "keys and certificates instantly. Purge protection prevents "
                "permanent deletion within the retention window even by an "
                "attacker with Owner rights."
            ),
            attack_techniques=("T1485", "T1098"),
        )

    def run(self, ctx: Context) -> Iterable[Finding]:
        for kv in ctx.client.key_vaults():
            gaps = []
            if not kv.get("soft_delete_enabled"):
                gaps.append("soft-delete disabled")
            if not kv.get("purge_protection_enabled"):
                gaps.append("purge protection disabled")
            if not gaps:
                continue
            yield Finding(
                check_id=self.id,
                title=self.title,
                severity=Severity.HIGH,
                resource=f"{kv['resource_group']}/{kv['name']}",
                detail=", ".join(gaps),
                attack_techniques=self.attack_techniques,
                remediation=(
                    "Enable soft-delete (retention >= 7 days) and purge "
                    "protection on every production Key Vault."
                ),
            )


BASIC_CHECKS: list[Check] = [
    PublicStorageCheck(),
    StorageTlsCheck(),
    NsgWideOpenCheck(),
    StaleGuestCheck(),
    MfaRegistrationCheck(),
    KeyVaultSoftDeleteCheck(),
]
