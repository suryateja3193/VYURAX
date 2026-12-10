"""Regression coverage for actual runtime Layer 2 deployment."""

import secrets

import pytest

from fastapi.testclient import TestClient

from backend.app.runtime import create_runtime_app
from backend.app.core.layer2_monitoring import (
    LAYER2_MONITORING_FUNCTIONS,
)


EXPECTED_IDS = {
    f"L2-{formation}-{role}"
    for formation in ("PRIMARY", "SECONDARY")
    for role in ("ACTIVE", "STANDBY")
}


@pytest.mark.parametrize("restart", [False, True])
def test_runtime_factory_layer2_inventory(
    tmp_path, monkeypatch, restart,
):
    database = tmp_path / "runtime.sqlite3"
    key = secrets.token_hex(32)

    monkeypatch.setenv(
        "VYURAX_EVENT_STORE_PATH", str(database)
    )
    monkeypatch.setenv(
        "VYURAX_EVENT_SHARED_SECRET",
        secrets.token_hex(32),
    )
    monkeypatch.setenv(
        "VYURAX_MONITORING_API_KEY", key
    )

    sessions = 2 if restart else 1

    for _ in range(sessions):
        application = create_runtime_app()

        with TestClient(application) as client:
            headers = {"X-API-Key": key}

            response = client.get(
                "/api/v1/monitoring/components",
                headers=headers,
            )

            assert response.status_code == 200

            general = response.json()
            live = general["live"]["data"]["components"]

            assert len(live) == 32

            layer2 = [
                item for item in live
                if item["layer_id"] == 2
            ]

            assert len(layer2) == 4
            assert {
                item["component_id"] for item in layer2
            } == EXPECTED_IDS

            assert all(
                item["function"]
                == "network_segmentation_and_traffic_control"
                for item in layer2
            )

            response = client.get(
                "/api/v1/monitoring/layer2",
                headers=headers,
            )

            assert response.status_code == 200

            payload = response.json()
            inventory = payload["component_inventory"]

            assert inventory["reported_count"] == 4
            assert inventory["expected_count"] == 4
            assert inventory["invalid_component_count"] == 0
            assert inventory["inventory_complete"] is True
            assert inventory["missing_component_ids"] == []
            assert inventory["state"] == "RUNTIME_REPORTED"

            assert {
                item["component_id"]
                for item in inventory["components"]
            } == EXPECTED_IDS

            assert all(
                item["pair_reference_consistent"] is True
                for item in payload["formations"]
            )

            assert payload["verified_live_capabilities"] == 0
            assert payload["operational_execution_authorized"] is False
            assert payload["live_segmentation_verified"] is False
            assert payload["reference_decision"] == "DENY"


def test_supported_function_identifiers_are_explicit():
    assert LAYER2_MONITORING_FUNCTIONS == frozenset({
        "network_segmentation",
        "network_segmentation_and_traffic_control",
    })


@pytest.mark.parametrize("value", [
    "",
    "network",
    "network_segmentation_extra",
    "NETWORK_SEGMENTATION",
    "external_perimeter_defense",
    "identity_and_access_security",
    "network_segmentation_and_traffic_control_extra",
])
def test_unrelated_function_identifiers_not_supported(value):
    assert value not in LAYER2_MONITORING_FUNCTIONS
