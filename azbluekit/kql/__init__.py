"""Library of KQL hunt queries shipped with azbluekit.

Each ``.kql`` file lives next to this module. The loader below lets you
grab the raw query text so you can run it against a Log Analytics
workspace via ``azure-monitor-query`` or paste it into Sentinel.
"""

from __future__ import annotations

from pathlib import Path

_KQL_DIR = Path(__file__).resolve().parent


def list_queries() -> list[str]:
    """Return the base names of every bundled KQL query."""
    return sorted(p.stem for p in _KQL_DIR.glob("*.kql"))


def load(name: str) -> str:
    """Return the raw KQL for ``name`` (e.g. ``'impossible_travel'``)."""
    path = _KQL_DIR / f"{name}.kql"
    if not path.exists():
        raise FileNotFoundError(
            f"No KQL query named {name!r}. Available: {list_queries()}"
        )
    return path.read_text(encoding="utf-8")


__all__ = ["list_queries", "load"]
