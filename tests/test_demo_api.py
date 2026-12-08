"""Authenticated browser demonstration interface regression."""

import pytest
from fastapi.testclient import TestClient

from backend.app.demo_app import create_demo_app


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
    controller = app.state.demonstration_controller
    return {
        "X-API-Key":
            controller.demonstration.monitoring_key
    }


def test_dashboard(client):
    result = client.get("/demo")
    assert result.status_code == 200
    assert "SYNTHETIC LABORATORY ONLY" in result.text
    assert "Simulate Compromise" in result.text
    assert result.headers["cache-control"] == "no-store"
    assert result.headers["x-frame-options"] == "DENY"


def test_dashboard_script(client):
    result = client.get("/demo.js")
    assert result.status_code == 200
    assert "/api/v1/demo/start" in result.text
    assert "localStorage" not in result.text
    assert "sessionStorage" not in result.text
    assert "innerHTML" not in result.text


@pytest.mark.parametrize("path", ["/", "/demo"])
def test_dashboard_routes(client, path):
    assert client.get(path).status_code == 200


@pytest.mark.parametrize(
    "supplied",
    [{}, {"X-API-Key": "wrong-key"}],
)
def test_authentication_rejected(client, supplied):
    assert client.get(
        "/api/v1/demo/state",
        headers=supplied,
    ).status_code == 401

    assert client.post(
        "/api/v1/demo/start",
        headers=supplied,
        json={
            "formation": "primary",
            "scenario": "successful_recovery",
        },
    ).status_code == 401


def test_duplicate_credentials_rejected(
    client,
    headers,
):
    key = headers["X-API-Key"]

    response = client.get(
        "/api/v1/demo/state",
        headers=[
            ("X-API-Key", key),
            ("X-API-Key", key),
        ],
    )

    assert response.status_code == 401


def test_initial_state(client, headers):
    response = client.get(
        "/api/v1/demo/state",
        headers=headers,
    )

    assert response.status_code == 200

    data = response.json()

    assert data["status"] == "READY"
    assert data["component_count"] == 32
    assert data["formation_count"] == 2
    assert data["layer_count"] == 8
    assert len(data["components"]) == 32
    assert data["operational_authorization"] is False

    assert all(
        component["status"] == "healthy"
        for component in data["components"]
    )


@pytest.mark.parametrize(
    "formation",
    ["primary", "secondary"],
)
@pytest.mark.parametrize(
    "scenario,expected",
    [
        ("successful_recovery", "COMPLETED"),
        ("verification_failure", "BLOCKED"),
        ("standby_unavailable", "BLOCKED"),
    ],
)
def test_http_scenarios(
    client,
    headers,
    formation,
    scenario,
    expected,
):
    response = client.post(
        "/api/v1/demo/start",
        headers=headers,
        json={
            "formation": formation,
            "scenario": scenario,
        },
    )

    assert response.status_code == 200

    data = response.json()

    assert data["status"] == expected
    assert data["component_count"] == 32
    assert data["operational_authorization"] is False

    result = data["result"]

    if scenario == "successful_recovery":
        assert result["laboratory_resource_status"] == "healthy"
        assert result["laboratory_resource_role"] == "standby"
        assert result["durable_component_status"] == "fenced"
        assert result["passed_categories"] == 6
        assert result["laboratory_reintegration_validated"]

    elif scenario == "verification_failure":
        assert result["passed_categories"] == 5
        assert not result["laboratory_reintegration_validated"]
        assert result["reintegration_receipt_id"] is None

    else:
        assert result["outcome"] == (
            "BLOCKED_NO_ELIGIBLE_STANDBY"
        )

    readback = client.get(
        "/api/v1/demo/state",
        headers=headers,
    ).json()

    assert readback["result"] == result

    duplicate = client.post(
        "/api/v1/demo/start",
        headers=headers,
        json={
            "formation": formation,
            "scenario": scenario,
        },
    )

    assert duplicate.status_code == 409


@pytest.mark.parametrize(
    "payload",
    [
        {"formation": "unknown",
         "scenario": "successful_recovery"},
        {"formation": "primary",
         "scenario": "arbitrary_execution"},
        {"formation": "primary",
         "scenario": "successful_recovery",
         "database_path": "/tmp/arbitrary.sqlite3"},
        {"formation": "primary"},
        {"formation": 1,
         "scenario": "successful_recovery"},
    ],
)
def test_invalid_payload(client, headers, payload):
    response = client.post(
        "/api/v1/demo/start",
        headers=headers,
        json=payload,
    )

    assert response.status_code == 422

    state = client.get(
        "/api/v1/demo/state",
        headers=headers,
    ).json()

    assert state["status"] == "READY"


def test_untrusted_origin(client, headers):
    response = client.post(
        "/api/v1/demo/start",
        headers={
            **headers,
            "Origin": "https://untrusted.example",
        },
        json={
            "formation": "primary",
            "scenario": "successful_recovery",
        },
    )

    assert response.status_code == 403


def test_untrusted_host(client):
    assert client.get(
        "/demo",
        headers={"Host": "untrusted.example"},
    ).status_code == 400


def test_nonlocal_client_rejected(app):
    with TestClient(
        app,
        base_url="http://127.0.0.1:8001",
        client=("192.0.2.10", 50000),
    ) as remote:
        assert remote.get("/demo").status_code == 403


def test_non_json_rejected(client, headers):
    result = client.post(
        "/api/v1/demo/start",
        headers=headers,
        data={"formation": "primary"},
    )

    assert result.status_code == 415


def test_private_demonstration_credential(app):
    demo = (
        app.state.demonstration_controller.demonstration
    )

    path = demo.session_root / "demonstration-api-key"

    assert path.is_file()
    assert not path.is_symlink()
    assert path.stat().st_mode & 0o077 == 0
    assert path.read_text().strip() == demo.monitoring_key


@pytest.mark.parametrize(
    "path",
    [
        "/docs",
        "/redoc",
        "/openapi.json",
        "/api/v1/monitoring/components",
        "/api/v1/demo/reset",
    ],
)
def test_unexposed_routes(client, path):
    expected = 405 if path == "/api/v1/demo/reset" else 404
    assert client.get(path).status_code == expected


def test_independent_app_credentials(
    app,
    client,
    headers,
):
    second = create_demo_app()

    first_runtime = (
        app.state.demonstration_controller.demonstration
    )

    second_runtime = (
        second.state.demonstration_controller.demonstration
    )

    assert (
        first_runtime.database_path
        != second_runtime.database_path
    )

    with TestClient(
        second,
        base_url="http://127.0.0.1:8001",
        client=("127.0.0.1", 50001),
    ) as connection:
        response = connection.get(
            "/api/v1/demo/state",
            headers=headers,
        )

        assert response.status_code == 401
