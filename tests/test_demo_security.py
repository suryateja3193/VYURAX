"""Final controlled demonstration security regression."""

import sqlite3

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
        "VYURAX_EVENT_STORE_PATH",
        raising=False,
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


@pytest.mark.parametrize("payload", [
    {"database_path": "/tmp/foreign.sqlite3"},
    {"delete_previous": True},
    {"operational_authorization": True},
])
def test_reset_rejects_unrecognized_fields(
    client, headers, payload
):
    before = client.get(
        "/api/v1/demo/state", headers=headers
    ).json()

    response = client.post(
        "/api/v1/demo/reset",
        headers=headers,
        json=payload,
    )

    assert response.status_code == 422

    after = client.get(
        "/api/v1/demo/state", headers=headers
    ).json()

    assert after == before


def test_duplicate_origin_rejected(client, headers):
    response = client.post(
        "/api/v1/demo/reset",
        headers=[
            ("X-API-Key", headers["X-API-Key"]),
            ("Origin", "http://127.0.0.1:8001"),
            ("Origin", "https://untrusted.example"),
        ],
        json={},
    )

    assert response.status_code == 403


def test_historical_journal_read_only(app):
    controller = app.state.demonstration_controller

    history = DemonstrationJournal(
        controller.demonstration.session_root,
        create=False,
    )

    before = history.events()

    with pytest.raises(PermissionError):
        history.append("UNAUTHORIZED", {})

    with pytest.raises(PermissionError):
        history.finish("COMPLETED", {})

    connection = history.connect()

    try:
        assert connection.execute(
            "PRAGMA query_only"
        ).fetchone()[0] == 1

        with pytest.raises(sqlite3.OperationalError):
            connection.execute(
                "DELETE FROM events"
            )
    finally:
        connection.close()

    assert history.events() == before


def test_terminal_event_result_atomicity(app):
    journal = app.state.demonstration_controller.journal

    journal.finish(
        "COMPLETED",
        {"total_execution_ns": 100},
    )

    assert journal.result()["status"] == "COMPLETED"

    before = journal.events()

    assert before[-1]["stage"] == "SCENARIO_FINISHED"

    with pytest.raises(sqlite3.IntegrityError):
        journal.finish(
            "BLOCKED",
            {"total_execution_ns": 200},
        )

    assert journal.events() == before
    assert journal.result()["status"] == "COMPLETED"


def test_failed_execution_is_not_reusable(
    app, client, headers, monkeypatch
):
    controller = app.state.demonstration_controller

    def fail(*args, **kwargs):
        raise RuntimeError("Synthetic execution failure.")

    monkeypatch.setattr(
        controller.service,
        "run_complete_recovery",
        fail,
    )

    payload = {
        "formation": "primary",
        "scenario": "successful_recovery",
    }

    response = client.post(
        "/api/v1/demo/start",
        headers=headers,
        json=payload,
    )

    assert response.status_code == 500

    data = client.get(
        "/api/v1/demo/state",
        headers=headers,
    ).json()

    assert data["status"] == "ERROR"
    assert data["result"] is None
    assert data["operational_authorization"] is False

    assert data["events"][-1]["stage"] == "SCENARIO_ERROR"

    assert controller.journal.result()["status"] == "ERROR"

    retry = client.post(
        "/api/v1/demo/start",
        headers=headers,
        json=payload,
    )

    assert retry.status_code == 409


def test_failed_journal_cannot_report_success(
    app, client, headers, monkeypatch
):
    controller = app.state.demonstration_controller

    def fail(*args, **kwargs):
        raise sqlite3.OperationalError(
            "Synthetic journal failure."
        )

    monkeypatch.setattr(
        controller.journal,
        "finish",
        fail,
    )

    response = client.post(
        "/api/v1/demo/start",
        headers=headers,
        json={
            "formation": "primary",
            "scenario": "cadr_success",
        },
    )

    assert response.status_code == 500

    data = client.get(
        "/api/v1/demo/state",
        headers=headers,
    ).json()

    assert data["status"] == "ERROR"
    assert data["result"] is None

    assert "SCENARIO_FINISHED" not in [
        item["stage"] for item in data["events"]
    ]
