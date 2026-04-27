"""Live Azure client facade.

The live facade translates Azure SDK / Graph SDK responses into the same
plain-dict shape emitted by :class:`azbluekit.mock.MockClient`, so the
checks layer is identical in both modes. Each accessor is lazy — nothing
is called unless a check actually needs it.

``azure-identity`` and the management SDKs are imported lazily so that
``pip install azbluekit`` without the ``[live]`` extra still works.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


class LiveClientError(RuntimeError):
    pass


def _require(pkg: str) -> Any:
    try:
        return __import__(pkg)
    except ImportError as exc:  # pragma: no cover - optional dependency
        raise LiveClientError(
            f"Missing optional dependency '{pkg}'. Install with "
            "`pip install 'azbluekit[live]'` or run with --mock."
        ) from exc


@dataclass
class LiveClient:
    """Thin read-only facade over azure-mgmt-* and Microsoft Graph.

    Live calls are intentionally *not* implemented inline — this class
    documents the expected shape and will raise a clear error until you
    wire in real SDK calls. The mock path gives you a working loop; swap
    in production data here when you're ready.
    """

    subscription_id: str
    tenant_id: str = ""

    def _credential(self) -> Any:  # pragma: no cover - network
        identity = _require("azure.identity")
        return identity.DefaultAzureCredential()

    # ---- Resource Manager ------------------------------------------------
    def storage_accounts(self) -> list[dict[str, Any]]:  # pragma: no cover
        raise LiveClientError(
            "Live storage account enumeration not wired up. Use "
            "azure-mgmt-storage StorageManagementClient.storage_accounts.list() "
            "and map to the dict shape in fixtures/storage_accounts.json."
        )

    def network_security_groups(self) -> list[dict[str, Any]]:  # pragma: no cover
        raise LiveClientError("Wire up azure-mgmt-network NetworkSecurityGroups.list_all()")

    def key_vaults(self) -> list[dict[str, Any]]:  # pragma: no cover
        raise LiveClientError("Wire up azure-mgmt-keyvault Vaults.list()")

    def role_assignments(self) -> list[dict[str, Any]]:  # pragma: no cover
        raise LiveClientError("Wire up azure-mgmt-authorization RoleAssignments.list_for_subscription()")

    def defender_alerts(self) -> list[dict[str, Any]]:  # pragma: no cover
        raise LiveClientError("Wire up azure-mgmt-security Alerts.list()")

    def diagnostic_settings(self) -> dict[str, Any]:  # pragma: no cover
        raise LiveClientError("Wire up azure-mgmt-monitor DiagnosticSettings.list()")

    # ---- Microsoft Graph -------------------------------------------------
    def users(self) -> list[dict[str, Any]]:  # pragma: no cover
        raise LiveClientError("Wire up msgraph-sdk users.get()")

    def conditional_access_policies(self) -> list[dict[str, Any]]:  # pragma: no cover
        raise LiveClientError("Wire up msgraph-sdk identity.conditionalAccess.policies.get()")

    def service_principals(self) -> list[dict[str, Any]]:  # pragma: no cover
        raise LiveClientError("Wire up msgraph-sdk servicePrincipals.get()")

    def signin_logs(self) -> list[dict[str, Any]]:  # pragma: no cover
        raise LiveClientError("Wire up msgraph-sdk auditLogs.signIns.get()")

    def audit_logs(self) -> list[dict[str, Any]]:  # pragma: no cover
        raise LiveClientError("Wire up msgraph-sdk auditLogs.directoryAudits.get()")


def build_client(mock: bool, subscription_id: str, tenant_id: str = "") -> Any:
    """Return either a ``MockClient`` or a ``LiveClient``."""
    if mock:
        from azbluekit.mock import MockClient

        return MockClient()
    return LiveClient(subscription_id=subscription_id, tenant_id=tenant_id)
