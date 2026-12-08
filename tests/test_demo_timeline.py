"""Persistent demonstration timeline, reset and CADR regression."""

import json
import subprocess
import sys

import pytest
from fastapi.testclient import TestClient

from backend.app.demo_app import create_demo_app
from backend.app.core.demo_journal import DemonstrationJournal


@pytest.fixture
def app(tmp_path, monkeypatch):
    home = tmp_path / "private-home"
    home.mkdir(mode=0o700)

    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv(
        "VYURAX_EVENT_STORE_PATH", raising=False
    )

    return create_demo_app()


@pytest.fixture
def client(app):
    with TestClient(
        app,
        base_url="http://127.0.0.1:8001",
        client=("127.0.0.1", 50000),
    ) as connection:
        yield connection


@pytest.fixture
def headers(app):
    return {
        "X-API-Key":
            app.state.demonstration_controller
            .demonstration.monitoring_key
    }


def run(client, headers, scenario, formation="primary"):
    response = client.post(
        "/api/v1/demo/start",
        headers=headers,
        json={
            "formation": formation,
            "scenario": scenario,
        },
    )

    assert response.status_code == 200, response.text

    return response.json()


@pytest.mark.parametrize("formation", ["primary", "secondary"])
def test_complete_recovery_timeline(client, headers, formation):
    data = run(
        client, headers, "successful_recovery", formation
    )

    stages = [event["stage"] for event in data["events"]]

    assert stages == [
        "SESSION_READY",
        "SCENARIO_STARTED",
        "COMPROMISE_INJECTED",
        "FAILOVER_COMPLETED",
        "ACRR_PREPARED",
        "CONTAINMENT_VALIDATED",
        "FORENSIC_EVIDENCE_PRESERVED",
        "REMEDIATION_VALIDATED",
        "ASSESSMENT_VALIDATED",
        "LABORATORY_APPROVAL_VALIDATED",
        "LABORATORY_REINTEGRATION_VALIDATED",
        "SCENARIO_FINISHED",
    ]

    assert data["result"]["total_execution_ns"] > 0

    assert [
        event["sequence"] for event in data["events"]
    ] == list(range(1, len(stages) + 1))

    elapsed = [
        event["elapsed_ns"] for event in data["events"]
    ]

    assert elapsed == sorted(elapsed)

    assert client.get(
        "/api/v1/demo/events",
        headers=headers,
    ).json() == data["events"]


@pytest.mark.parametrize("formation", ["primary", "secondary"])
def test_failed_assessment_timeline(client, headers, formation):
    data = run(
        client, headers, "verification_failure", formation
    )

    stages = [event["stage"] for event in data["events"]]

    assert "ASSESSMENT_FAILED" in stages
    assert "LABORATORY_APPROVAL_VALIDATED" not in stages
    assert "LABORATORY_REINTEGRATION_VALIDATED" not in stages
    assert data["status"] == "BLOCKED"


def test_unavailable_standby_timeline(client, headers):
    data = run(client, headers, "standby_unavailable")

    stages = [event["stage"] for event in data["events"]]

    assert "BLOCKED_NO_ELIGIBLE_STANDBY" in stages
    assert "ACRR_PREPARED" not in stages


@pytest.mark.parametrize("formation", ["primary", "secondary"])
@pytest.mark.parametrize("scenario,outcome,active", [
    ("cadr_success", "CADR_ROTATION_COMPLETED", "replacement"),
    ("cadr_policy_rejection", "CADR_POLICY_REJECTED", "original"),
    ("cadr_health_failure", "CADR_HEALTH_ROLLBACK", "original"),
])
def test_cadr_scenarios(
    client, headers, formation, scenario, outcome, active
):
    before = client.get(
        "/api/v1/demo/state", headers=headers
    ).json()["components"]

    data = run(client, headers, scenario, formation)

    assert data["result"]["outcome"] == outcome
    assert data["result"]["active_strategy"] == active
    assert data["components"] == before

    assert data["status"] == (
        "COMPLETED" if scenario == "cadr_success"
        else "BLOCKED"
    )

    assert data["result"]["operational_authorization"] is False

    assert outcome in [
        event["stage"] for event in data["events"]
    ]


def test_reset_preserves_previous_session(app, client, headers):
    data = run(client, headers, "successful_recovery")

    controller = app.state.demonstration_controller

    previous_root = controller.demonstration.session_root
    previous_database = controller.demonstration.database_path
    previous_events = data["events"]

    response = client.post(
        "/api/v1/demo/reset",
        headers=headers,
        json={},
    )

    assert response.status_code == 200

    fresh = response.json()

    assert fresh["status"] == "READY"
    assert fresh["session_id"] != data["session_id"]
    assert fresh["result"] is None
    assert len(fresh["components"]) == 32

    assert all(
        item["status"] == "healthy"
        for item in fresh["components"]
    )

    assert previous_database.exists()
    assert previous_root.exists()

    historical = DemonstrationJournal(
        previous_root, create=False
    )

    assert historical.events() == previous_events

    assert historical.result()["result"] == data["result"]

    assert controller.demonstration.database_path != (
        previous_database
    )

    history = client.get(
        "/api/v1/demo/history", headers=headers
    ).json()

    assert len(history) == 1
    assert history[0]["session_id"] == data["session_id"]

    second = run(client, headers, "verification_failure")

    assert second["status"] == "BLOCKED"


def test_reset_while_busy_rejected(app, client, headers):
    controller = app.state.demonstration_controller

    controller.execution_lock.acquire()

    try:
        response = client.post(
            "/api/v1/demo/reset",
            headers=headers,
            json={},
        )

        assert response.status_code == 409

    finally:
        controller.execution_lock.release()


def test_reset_requires_authentication(client):
    assert client.post(
        "/api/v1/demo/reset",
        json={},
    ).status_code == 401


@pytest.mark.parametrize("path", [
    "/api/v1/demo/history",
    "/api/v1/demo/events",
])
def test_event_read_requires_authentication(client, path):
    assert client.get(path).status_code == 401


def test_new_process_historical_readback(
    app, client, headers
):
    data = run(client, headers, "successful_recovery")

    completed = subprocess.run(
        [
            sys.executable,
            "-B",
            "-m",
            "backend.app.demo_history",
            data["session_id"],
        ],
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )

    historical = json.loads(completed.stdout)

    assert historical["historical_only"] is True
    assert historical["runtime_reopened"] is False
    assert historical["operational_authorization"] is False

    assert historical["result"]["result"] == data["result"]
    assert historical["events"] == data["events"]


def test_journal_private_permissions(app):
    journal = app.state.demonstration_controller.journal

    assert journal.path.is_file()
    assert journal.path.stat().st_mode & 0o077 == 0
    assert journal.path.stat().st_nlink == 1


def test_journal_rejects_foreign_location(tmp_path):
    with pytest.raises(PermissionError):
        DemonstrationJournal(tmp_path)


def test_dashboard_timeline_controls(client):
    html = client.get("/demo").text

    assert "Backend execution timeline" in html
    assert "Reset Laboratory Session" in html
    assert "CADR — Successful rotation" in html

    javascript = client.get("/demo.js").text

    assert "/api/v1/demo/reset" in javascript
    assert "/api/v1/demo/history" in javascript
    assert "localStorage" not in javascript
    assert "sessionStorage" not in javascript
