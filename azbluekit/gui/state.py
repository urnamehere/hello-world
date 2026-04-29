"""Editable in-memory tenant state for the GUI lab.

Wraps the same JSON fixtures that :class:`azbluekit.mock.MockClient` reads,
but keeps them mutable so the UI can rewrite a storage account, an NSG
rule, or a user record between check runs without touching disk. Exposes
the exact same accessor surface the checks layer expects, so every basic /
intermediate / expert check works against the lab unchanged.
"""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from azbluekit.mock import FIXTURES_DIR

# (key, filename, label, kind) — kind is "list" or "object" so the UI knows
# what shape to validate on save.
FIXTURE_FILES: list[tuple[str, str, str, str]] = [
    ("storage_accounts", "storage_accounts.json", "Storage accounts", "list"),
    ("nsgs", "nsgs.json", "Network security groups", "list"),
    ("users", "users.json", "Entra users", "list"),
    ("key_vaults", "key_vaults.json", "Key vaults", "list"),
    ("role_assignments", "role_assignments.json", "Role assignments", "list"),
    ("conditional_access", "conditional_access.json", "Conditional Access policies", "list"),
    ("service_principals", "service_principals.json", "Service principals", "list"),
    ("signin_logs", "signin_logs.json", "Sign-in logs", "list"),
    ("audit_logs", "audit_logs.json", "Audit logs", "list"),
    ("defender_alerts", "defender_alerts.json", "Defender alerts", "list"),
    ("diagnostic_settings", "diagnostic_settings.json", "Diagnostic settings", "object"),
]

_KEY_TO_FILE = {key: filename for key, filename, _, _ in FIXTURE_FILES}
_KEY_TO_KIND = {key: kind for key, _, _, kind in FIXTURE_FILES}
_KEY_TO_LABEL = {key: label for key, _, label, _ in FIXTURE_FILES}


class FixtureValidationError(ValueError):
    """Raised when a user-supplied JSON document is malformed."""


@dataclass
class LabState:
    """Editable in-memory copy of every fixture, with MockClient's shape."""

    fixtures_dir: Path = FIXTURES_DIR
    data: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.data:
            self.reset()

    # ---- I/O ------------------------------------------------------------
    def reset(self) -> None:
        """Reload every fixture from disk, discarding edits."""
        fresh: dict[str, Any] = {}
        for key, filename, _, _ in FIXTURE_FILES:
            with (self.fixtures_dir / filename).open("r", encoding="utf-8") as fh:
                fresh[key] = json.load(fh)
        self.data = fresh

    def snapshot(self) -> dict[str, Any]:
        """Deep copy of every fixture (useful for diffing before/after)."""
        return copy.deepcopy(self.data)

    # ---- Editing -------------------------------------------------------
    def get_raw(self, key: str) -> str:
        if key not in self.data:
            raise KeyError(key)
        return json.dumps(self.data[key], indent=2)

    def update_raw(self, key: str, raw: str) -> None:
        if key not in _KEY_TO_FILE:
            raise KeyError(key)
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise FixtureValidationError(f"Invalid JSON: {exc.msg} (line {exc.lineno}, col {exc.colno})") from exc
        kind = _KEY_TO_KIND[key]
        if kind == "list" and not isinstance(parsed, list):
            raise FixtureValidationError(f"Expected a JSON list for '{key}', got {type(parsed).__name__}.")
        if kind == "object" and not isinstance(parsed, dict):
            raise FixtureValidationError(f"Expected a JSON object for '{key}', got {type(parsed).__name__}.")
        self.data[key] = parsed

    def label(self, key: str) -> str:
        return _KEY_TO_LABEL[key]

    # ---- MockClient surface --------------------------------------------
    # Each check pulls its data through these accessors. Returning deep
    # copies keeps the checks from mutating the lab state mid-run.
    def storage_accounts(self) -> list[dict[str, Any]]:
        return copy.deepcopy(self.data["storage_accounts"])

    def network_security_groups(self) -> list[dict[str, Any]]:
        return copy.deepcopy(self.data["nsgs"])

    def users(self) -> list[dict[str, Any]]:
        return copy.deepcopy(self.data["users"])

    def key_vaults(self) -> list[dict[str, Any]]:
        return copy.deepcopy(self.data["key_vaults"])

    def role_assignments(self) -> list[dict[str, Any]]:
        return copy.deepcopy(self.data["role_assignments"])

    def conditional_access_policies(self) -> list[dict[str, Any]]:
        return copy.deepcopy(self.data["conditional_access"])

    def service_principals(self) -> list[dict[str, Any]]:
        return copy.deepcopy(self.data["service_principals"])

    def signin_logs(self) -> list[dict[str, Any]]:
        return copy.deepcopy(self.data["signin_logs"])

    def audit_logs(self) -> list[dict[str, Any]]:
        return copy.deepcopy(self.data["audit_logs"])

    def defender_alerts(self) -> list[dict[str, Any]]:
        return copy.deepcopy(self.data["defender_alerts"])

    def diagnostic_settings(self) -> dict[str, Any]:
        return copy.deepcopy(self.data["diagnostic_settings"])
