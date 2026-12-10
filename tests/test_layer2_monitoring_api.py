"""Authenticated read-only Layer 2 monitoring API tests."""

import json
import secrets

from types import SimpleNamespace

import pytest

from fastapi.testclient import TestClient

from backend.app.main import create_app

from backend.app.core.component_manager import (
    ComponentManager,
)

from backend.app.core.monitoring_service import (
    MonitoringService,
)

from test_layer2_monitoring import (
    components,
    denied,
)

from dataclasses import replace


@pytest.fixture
def service():
    manager = ComponentManager()

    manager.register_many(tuple(
        replace(item, component_generation=0)
        for item in components().values()
    ))

    return MonitoringService(
        component_manager=manager,
        aslfr_engine=None,
        rotation_coordinator=SimpleNamespace(
            get_all_states=lambda: {},
        ),
        cadr_engine=SimpleNamespace(
            get_monitoring_snapshot=lambda: {},
        ),
        integration_engine=None,
    )


@pytest.fixture
def configured(service):
    key = secrets.token_hex(32)

    app = create_app(
        monitoring_service=service,
        monitoring_api_key=key,
    )

    path = "/api/v1/monitoring/layer2"

    # Validate the actual application routing contract,
    # rather than assuming directly flattened app.routes.
    schema = app.openapi()
    operations = schema.get("paths", {}).get(path, {})

    methods = {
        name for name in operations
        if name.lower() in {
            "get", "post", "put", "patch",
            "delete", "head", "options", "trace",
        }
    }

    assert methods == {"get"}, (
        "Layer 2 route absent or unexpected HTTP methods"
    )

    return app, key, path


def test_registered_get_route(configured):
    app, key, path = configured

    assert path == "/api/v1/monitoring/layer2"

    with TestClient(app) as client:
        response = client.get(
            path, headers={"X-API-Key": key}
        )

    assert response.status_code == 200


@pytest.mark.parametrize("mode", (
    "missing", "incorrect", "empty",
    "truncated", "extended", "different_case",
))
def test_api_key_rejected(configured, mode):
    app, key, path = configured

    values = {
        "incorrect": "invalid-key",
        "empty": "",
        "truncated": key[:-1],
        "extended": key+"x",
        "different_case": key.upper()+"X",
    }

    headers = (
        {} if mode == "missing"
        else {"X-API-Key": values[mode]}
    )

    with TestClient(app) as client:
        response = client.get(path, headers=headers)

    assert response.status_code == 401
    assert key not in response.text


@pytest.mark.parametrize("method", (
    "POST", "PUT", "PATCH", "DELETE",
))
@pytest.mark.parametrize("authenticated", (False, True))
def test_write_methods_unavailable(
    configured, method, authenticated,
):
    app, key, path = configured

    headers = (
        {"X-API-Key": key}
        if authenticated else {}
    )

    with TestClient(app) as client:
        response = client.request(
            method, path, headers=headers,
        )

    assert response.status_code == 405


def test_authenticated_payload(configured):
    app, key, path = configured

    with TestClient(app) as client:
        response = client.get(
            path, headers={"X-API-Key": key}
        )

    assert response.status_code == 200
    payload = response.json()

    assert payload["layer_id"] == 2
    assert payload["schema_version"] == 1
    assert payload["component_inventory"]["reported_count"] == 4
    assert len(payload["formations"]) == 2
    assert payload["segmentation"]["zone_count"] == 12
    assert payload["segmentation"]["default_deny_count"] == 144
    assert payload["reference_reviewable_count"] == 5
    assert payload["runtime_reported_count"] == 2
    assert len(payload["capabilities"]) == 9

    denied(payload)


@pytest.mark.parametrize("mechanism", (
    "ASLFR", "CADR", "ACRR",
))
def test_offline_mechanism_disclosure(configured, mechanism):
    app, key, path = configured

    with TestClient(app) as client:
        response = client.get(
            path, headers={"X-API-Key": key}
        )

    assert response.status_code == 200

    payload = response.json()
    item = payload["defensive_mechanisms"][mechanism]

    assert item["implementation"] == "OFFLINE_REFERENCE"
    assert item["runtime_operation_state"] == "NOT_ESTABLISHED"
    assert not item["live_operation_verified"]
    assert not item["operational_execution_authorized"]

    denied(payload)


@pytest.mark.parametrize("capability", (
    "SECURITY_TELEMETRY",
    "SECURITY_EVENTS",
))
def test_missing_live_provider_disclosed(configured, capability):
    app, key, path = configured

    with TestClient(app) as client:
        response = client.get(
            path, headers={"X-API-Key": key}
        )

    assert response.status_code == 200

    payload = response.json()

    item = next(
        item for item in payload["capabilities"]
        if item["capability"] == capability
    )

    assert item["state"] == "MISSING"
    denied(payload)


def test_unconfigured_service_returns_503(configured):
    app, key, path = configured

    app.state.monitoring_service = None

    with TestClient(app) as client:
        response = client.get(
            path, headers={"X-API-Key": key}
        )

    assert response.status_code == 503


def test_unconfigured_authentication_returns_503(configured):
    app, key, path = configured

    app.state.monitoring_api_key = None

    with TestClient(app) as client:
        response = client.get(
            path, headers={"X-API-Key": key}
        )

    assert response.status_code == 503


def test_no_sensitive_payload_fields(configured):
    app, key, path = configured

    with TestClient(app) as client:
        response = client.get(
            path, headers={"X-API-Key": key}
        )

    assert response.status_code == 200
    assert key not in response.text

    forbidden = {
        "observer_id", "evidence_sha256",
        "api_key", "shared_secret", "password",
        "database_path", "traceback",
    }

    def inspect(value):
        if isinstance(value, dict):
            assert not forbidden.intersection(value)

            for child in value.values():
                inspect(child)

        elif isinstance(value, list):
            for child in value:
                inspect(child)

    inspect(response.json())


def test_authentication_precedes_collection(configured, monkeypatch):
    app, key, path = configured

    calls = []

    def forbidden(*args, **kwargs):
        calls.append(True)
        raise AssertionError("Collection must not execute")

    monkeypatch.setattr(
        MonitoringService,
        "get_layer2",
        forbidden,
    )

    with TestClient(app) as client:
        assert client.get(path).status_code == 401

        assert client.get(
            path,
            headers={"X-API-Key": "incorrect"},
        ).status_code == 401

    assert calls == []


def test_authenticated_service_delegation(
    configured, monkeypatch,
):
    app, key, path = configured

    original = MonitoringService.get_layer2
    calls = []

    def observed(self):
        calls.append(True)
        return original(self)

    monkeypatch.setattr(
        MonitoringService,
        "get_layer2",
        observed,
    )

    with TestClient(app) as client:
        response = client.get(
            path, headers={"X-API-Key": key}
        )

    assert response.status_code == 200
    assert calls == [True]

    denied(response.json())


@pytest.mark.parametrize("endpoint", (
    "health", "overview", "components",
    "formations", "aslfr", "cadr",
    "events", "audit", "acrr", "layer1",
))
def test_existing_route_authentication_preserved(
    configured, endpoint,
):
    app, key, path = configured

    with TestClient(app) as client:
        response = client.get(
            "/api/v1/monitoring/"+endpoint
        )

    assert response.status_code == 401


def test_repeated_read_only_collection(configured):
    app, key, path = configured

    with TestClient(app) as client:
        first = client.get(
            path, headers={"X-API-Key": key}
        )
        second = client.get(
            path, headers={"X-API-Key": key}
        )

    assert first.status_code == second.status_code == 200

    first = first.json()
    second = second.json()

    assert (
        first["component_inventory"]
        == second["component_inventory"]
    )

    assert first["formations"] == second["formations"]
    assert first["segmentation"] == second["segmentation"]

    denied(first)
    denied(second)
