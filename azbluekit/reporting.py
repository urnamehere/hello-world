"""Render findings as rich text or JSON."""

from __future__ import annotations

import json
from collections import Counter
from typing import Iterable

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from azbluekit.checks.base import Finding, Severity

SEV_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
SEV_COLOR = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "white",
}


def render_text(findings: Iterable[Finding], console: Console | None = None) -> None:
    console = console or Console()
    findings = list(findings)
    if not findings:
        console.print(Panel.fit("No findings. Either very well done, or look harder.", style="green"))
        return

    counts = Counter(f.severity for f in findings)
    summary = Text()
    for sev in SEV_ORDER:
        if counts[sev]:
            summary.append(f"{counts[sev]} {sev.value}  ", style=SEV_COLOR[sev])
    console.print(Panel(summary, title=f"{len(findings)} finding(s)", expand=False))

    table = Table(show_lines=True, header_style="bold")
    table.add_column("Severity", width=10)
    table.add_column("Check")
    table.add_column("Resource", overflow="fold")
    table.add_column("Detail", overflow="fold")
    table.add_column("ATT&CK", width=18)

    findings.sort(key=lambda f: SEV_ORDER.index(f.severity))
    for f in findings:
        table.add_row(
            Text(f.severity.value.upper(), style=SEV_COLOR[f.severity]),
            f"{f.check_id}\n{f.title}",
            f.resource,
            f.detail,
            ", ".join(f.attack_techniques) or "-",
        )
    console.print(table)


def render_json(findings: Iterable[Finding]) -> str:
    return json.dumps([f.to_dict() for f in findings], indent=2, default=str)
