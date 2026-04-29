"""`azbluekit` command-line entry point."""

from __future__ import annotations

import sys

import click
from rich.console import Console

from azbluekit import __version__
from azbluekit.auth import build_client
from azbluekit.checks import ALL_CHECKS, checks_for
from azbluekit.checks.base import Context, Finding, Tier
from azbluekit.reporting import render_json, render_text


@click.group()
@click.version_option(__version__, prog_name="azbluekit")
def main() -> None:
    """Azure Blue Team learning kit."""


@main.command("list")
@click.option("--tier", type=click.Choice(["basic", "intermediate", "expert", "all"]), default="all")
def list_cmd(tier: str) -> None:
    """List every check available at a tier."""
    console = Console()
    for c in checks_for(tier):
        console.print(f"[bold]{c.id}[/]  ([cyan]{c.tier.value}[/])  {c.title}")
        console.print(f"  [dim]{c.teaches}[/]\n")


@main.command()
@click.option("--tier", type=click.Choice(["basic", "intermediate", "expert", "all"]), default="basic")
@click.option("--mock/--live", default=True, help="Offline fixtures (default) or live Azure.")
@click.option("--subscription", "subscription_id", default="mock-subscription", help="Live subscription id.")
@click.option("--tenant", "tenant_id", default="", help="Entra tenant id (live mode).")
@click.option("--format", "fmt", type=click.Choice(["text", "json"]), default="text")
@click.option("--fail-on", type=click.Choice(["critical", "high", "medium", "low", "info", "never"]),
              default="never", help="Exit 1 if a finding meets this severity or higher.")
def run(tier: str, mock: bool, subscription_id: str, tenant_id: str, fmt: str, fail_on: str) -> None:
    """Run checks for a tier and print findings."""
    client = build_client(mock=mock, subscription_id=subscription_id, tenant_id=tenant_id)
    ctx = Context(client=client, subscription_id=subscription_id, tenant_id=tenant_id)

    findings: list[Finding] = []
    for check in checks_for(tier):
        findings.extend(check.run(ctx))

    if fmt == "json":
        click.echo(render_json(findings))
    else:
        render_text(findings)

    if fail_on != "never":
        threshold = ["info", "low", "medium", "high", "critical"].index(fail_on)
        for f in findings:
            if ["info", "low", "medium", "high", "critical"].index(f.severity.value) >= threshold:
                sys.exit(1)


@main.command("teach")
@click.argument("check_id")
def teach(check_id: str) -> None:
    """Print the lesson for a specific check."""
    console = Console()
    for c in ALL_CHECKS:
        if c.id.lower() == check_id.lower():
            console.rule(f"{c.id} — {c.title}")
            console.print(f"[bold]Tier:[/] {c.tier.value}")
            if c.attack_techniques:
                console.print(f"[bold]ATT&CK:[/] {', '.join(c.attack_techniques)}")
            console.print()
            console.print(c.teaches)
            return
    click.echo(f"No check with id {check_id!r}. Try `azbluekit list`.", err=True)
    sys.exit(2)


@main.command("kql")
@click.argument("name", required=False)
def kql_cmd(name: str | None) -> None:
    """List or print bundled KQL hunt queries."""
    from azbluekit import kql as kql_mod
    console = Console()
    if name is None:
        for n in kql_mod.list_queries():
            console.print(f"- {n}")
        return
    console.print(kql_mod.load(name))


@main.command("gui")
@click.option("--host", default="127.0.0.1", show_default=True, help="Bind address.")
@click.option("--port", default=5000, show_default=True, type=int, help="TCP port.")
@click.option("--debug/--no-debug", default=False, help="Run Flask in debug mode (autoreload).")
def gui_cmd(host: str, port: int, debug: bool) -> None:
    """Launch the editable lab GUI in the browser.

    Loads the bundled fixtures into mutable in-memory state. Edit any
    document, save, and reload the findings page to watch checks fire or
    clear in real time. Requires the ``[gui]`` extra (Flask).
    """
    try:
        from azbluekit.gui import create_app
    except RuntimeError as exc:  # pragma: no cover - depends on optional install
        click.echo(str(exc), err=True)
        sys.exit(2)
    app = create_app()
    click.echo(f"azbluekit lab on http://{host}:{port}/  (Ctrl-C to stop)")
    app.run(host=host, port=port, debug=debug)


if __name__ == "__main__":  # pragma: no cover
    main()
