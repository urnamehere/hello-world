"""Fixture-backed Azure client used for offline learning.

Mirrors the shape of the live ``AzureClient`` facade in ``azbluekit.auth``
so every check is agnostic to whether it's running against real Azure or
against the bundled JSON fixtures.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "fixtures"


def _load(name: str) -> Any:
    path = FIXTURES_DIR / name
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


@dataclass
class MockClient:
    """Read-only fake with the same surface as the live client.

    Data is loaded lazily so a user who only runs ``--tier basic`` never
    touches the audit-log or Defender fixtures.
    """

    fixtures_dir: Path = FIXTURES_DIR

    def storage_accounts(self) -> list[dict[str, Any]]:
        return _load("storage_accounts.json")

    def network_security_groups(self) -> list[dict[str, Any]]:
        return _load("nsgs.json")

    def users(self) -> list[dict[str, Any]]:
        return _load("users.json")

    def key_vaults(self) -> list[dict[str, Any]]:
        return _load("key_vaults.json")

    def role_assignments(self) -> list[dict[str, Any]]:
        return _load("role_assignments.json")

    def conditional_access_policies(self) -> list[dict[str, Any]]:
        return _load("conditional_access.json")

    def service_principals(self) -> list[dict[str, Any]]:
        return _load("service_principals.json")

    def signin_logs(self) -> list[dict[str, Any]]:
        return _load("signin_logs.json")

    def audit_logs(self) -> list[dict[str, Any]]:
        return _load("audit_logs.json")

    def defender_alerts(self) -> list[dict[str, Any]]:
        return _load("defender_alerts.json")

    def diagnostic_settings(self) -> dict[str, Any]:
        return _load("diagnostic_settings.json")
