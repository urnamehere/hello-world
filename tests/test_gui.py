"""Tests for the editable lab GUI.

These tests use Flask's test client (no live server). They verify three
things: the index page reports findings, editing a fixture rewrites the
in-memory state, and the round-trip actually changes the findings list.
"""

from __future__ import annotations

import json

import pytest

flask = pytest.importorskip("flask")  # the [gui] extra is optional

from azbluekit.gui import LabState, create_app  # noqa: E402


@pytest.fixture
def state() -> LabState:
    return LabState()


@pytest.fixture
def client(state: LabState):
    app = create_app(state)
    app.config["TESTING"] = True
    return app.test_client()


def test_index_renders_findings(client) -> None:
    resp = client.get("/")
    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    # Fixtures are tuned to fire several checks; key ids should be visible.
    assert "BASIC-NET-001" in body
    assert "EXP-PATH-001" in body
    assert "Live findings" in body


def test_index_filters_by_tier(client) -> None:
    resp = client.get("/?tier=basic")
    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    findings_table = body.split('class="findings"', 1)[1].split("</table>", 1)[0]
    # Basic-tier checks should appear in the findings table; expert ones shouldn't.
    assert "BASIC-STG-001" in findings_table
    assert "EXP-PATH-001" not in findings_table


def test_edit_fixture_get(client) -> None:
    resp = client.get("/fixtures/storage_accounts")
    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    assert "stgfinancereports" in body
    assert "<textarea" in body


def _findings_section(body: str) -> str:
    if 'class="findings"' not in body:
        return ""
    return body.split('class="findings"', 1)[1].split("</table>", 1)[0]


def test_edit_fixture_round_trip_clears_finding(client, state: LabState) -> None:
    # Confirm the public-storage finding is firing initially.
    resp = client.get("/?tier=basic")
    assert "BASIC-STG-001" in _findings_section(resp.get_data(as_text=True))

    # Lock down every storage account in the lab tenant.
    accounts = state.data["storage_accounts"]
    for acct in accounts:
        acct["allow_blob_public_access"] = False
        for c in acct.get("containers", []):
            c["public_access"] = "none"
    new_body = json.dumps(accounts)

    resp = client.post(
        "/fixtures/storage_accounts",
        data={"body": new_body},
        follow_redirects=True,
    )
    assert resp.status_code == 200

    # Re-render findings — BASIC-STG-001 should no longer appear in the table.
    resp = client.get("/?tier=basic")
    assert "BASIC-STG-001" not in _findings_section(resp.get_data(as_text=True))


def test_edit_fixture_rejects_bad_json(client) -> None:
    resp = client.post(
        "/fixtures/storage_accounts",
        data={"body": "{not json"},
    )
    assert resp.status_code == 200
    assert "Invalid JSON" in resp.get_data(as_text=True)


def test_edit_fixture_rejects_wrong_shape(client) -> None:
    # storage_accounts is declared as a list — submitting an object should fail.
    resp = client.post(
        "/fixtures/storage_accounts",
        data={"body": "{}"},
    )
    assert resp.status_code == 200
    assert "Expected a JSON list" in resp.get_data(as_text=True)


def test_unknown_fixture_returns_404(client) -> None:
    resp = client.get("/fixtures/does_not_exist")
    assert resp.status_code == 404


def test_reset_restores_disk_state(client, state: LabState) -> None:
    state.data["storage_accounts"] = []  # simulate edits
    resp = client.post("/reset", follow_redirects=True)
    assert resp.status_code == 200
    assert state.data["storage_accounts"], "reset should reload fixtures from disk"


def test_healthz(client) -> None:
    resp = client.get("/healthz")
    assert resp.status_code == 200
    payload = resp.get_json()
    assert payload["status"] == "ok"
    assert "storage_accounts" in payload["fixtures"]
