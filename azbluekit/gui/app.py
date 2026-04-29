"""Flask app for the editable azbluekit lab UI."""

from __future__ import annotations

from collections import Counter
from typing import Any

from azbluekit.checks import ALL_CHECKS, checks_for
from azbluekit.checks.base import Context, Finding, Severity, Tier
from azbluekit.gui.state import FIXTURE_FILES, FixtureValidationError, LabState

SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
TIER_CHOICES = ["all", "basic", "intermediate", "expert"]


def _run_checks(state: LabState, tier: str) -> list[Finding]:
    ctx = Context(client=state, subscription_id="lab-subscription", tenant_id="lab-tenant")
    findings: list[Finding] = []
    for check in checks_for(tier):
        findings.extend(check.run(ctx))
    findings.sort(key=lambda f: SEVERITY_ORDER.index(f.severity))
    return findings


def _summary(findings: list[Finding]) -> dict[str, int]:
    counts = Counter(f.severity for f in findings)
    return {sev.value: counts.get(sev, 0) for sev in SEVERITY_ORDER}


def _checks_overview() -> list[dict[str, Any]]:
    by_tier: dict[str, list[dict[str, Any]]] = {"basic": [], "intermediate": [], "expert": []}
    for check in ALL_CHECKS:
        by_tier[check.tier.value].append(
            {
                "id": check.id,
                "title": check.title,
                "teaches": check.teaches,
                "attack_techniques": list(check.attack_techniques),
            }
        )
    return [{"tier": t, "checks": by_tier[t]} for t in ("basic", "intermediate", "expert")]


def create_app(state: LabState | None = None):
    try:
        from flask import Flask, abort, flash, redirect, render_template, request, url_for
    except ImportError as exc:  # pragma: no cover - optional dependency
        raise RuntimeError(
            "Flask is required for the lab GUI. Install with `pip install 'azbluekit[gui]'`."
        ) from exc

    state = state or LabState()
    app = Flask(
        __name__,
        template_folder="templates",
        static_folder="static",
    )
    app.config["SECRET_KEY"] = "azbluekit-lab"  # only used for flash messages
    app.config["LAB_STATE"] = state

    @app.context_processor
    def _inject() -> dict[str, Any]:
        return {
            "fixture_files": FIXTURE_FILES,
            "tier_choices": TIER_CHOICES,
        }

    @app.route("/")
    def index():
        tier = request.args.get("tier", "all")
        if tier not in TIER_CHOICES:
            tier = "all"
        findings = _run_checks(state, tier)
        return render_template(
            "index.html",
            tier=tier,
            findings=[f.to_dict() for f in findings],
            summary=_summary(findings),
            total=len(findings),
            checks_overview=_checks_overview(),
        )

    @app.route("/fixtures/<key>", methods=["GET", "POST"])
    def edit_fixture(key: str):
        if key not in {k for k, _, _, _ in FIXTURE_FILES}:
            abort(404)
        error = None
        if request.method == "POST":
            raw = request.form.get("body", "")
            try:
                state.update_raw(key, raw)
                flash(f"{state.label(key)} updated.", "success")
                return redirect(url_for("edit_fixture", key=key))
            except FixtureValidationError as exc:
                error = str(exc)
                body = raw
        else:
            body = state.get_raw(key)
        return render_template(
            "edit.html",
            key=key,
            label=state.label(key),
            body=body if request.method == "POST" else state.get_raw(key),
            error=error,
        )

    @app.route("/reset", methods=["POST"])
    def reset():
        state.reset()
        flash("Lab state reset to bundled fixtures.", "success")
        return redirect(url_for("index"))

    @app.route("/healthz")
    def healthz():
        return {"status": "ok", "fixtures": list(state.data.keys())}

    return app
