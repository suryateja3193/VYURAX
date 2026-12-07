
"""Cross-module Layer 1 advisory integration regression.

All observations are synthetic or explicitly supplied test data.
No operational execution, sensor control, firewall modification,
or production database access is authorized by these tests.
"""

import secrets

from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from fastapi.testclient import TestClient

from backend.app.runtime import create_runtime_app
from backend.app.core.layer1_monitoring import (
    Layer1MonitoringReader,
)
from backend.app.core.runtime_observation_integration import (
    ObservationDomain,
    ObservationOrigin,
    ObservationState,
    RuntimeObservation,
    REQUIRED_DOMAINS,
    MAX_OBSERVATION_AGE,
)


COMPONENT_IDS = tuple(
    f"L1-{formation}-{role}"
    for formation in ("PRIMARY", "SECONDARY")
    for role in ("ACTIVE", "STANDBY")
)

AUTHORITY_FIELDS = (
    "evidence_authenticated",
    "operational_status_verified",
    "laboratory_isolation_verified",
    "operational_execution_authorized",
    "automatic_recovery_authorized",
    "automatic_rotation_authorized",
    "automatic_remediation_authorized",
    "firewall_mutation_authorized",
    "sensor_execution_authorized",
    "trust_restoration_authorized",
    "reintegration_authorized",
)

API = "/api/v1/monitoring"


@pytest.fixture
def runtime(tmp_path):
    key = secrets.token_hex(32)

    app = create_runtime_app(
        database_path=tmp_path / "isolated-runtime.sqlite3",
        event_shared_secret=secrets.token_bytes(32),
        monitoring_api_key=key,
    )

    with TestClient(app) as client:
        yield app.state.runtime, client, key


def observation(
    component,
    domain,
    *,
    age=timedelta(seconds=10),
    origin=ObservationOrigin.SYNTHETIC,
    state=ObservationState.EVIDENCE_CONSISTENT,
):
    return RuntimeObservation(
        domain=domain,
        origin=origin,
        state=state,
        formation=component.formation.value,
        layer_id=1,
        component_id=component.component_id,
        component_generation=component.component_generation,
        observer_id="controlled-validation-observer",
        observed_at=datetime.now(timezone.utc) - age,
        assessment_digest="a" * 64,
        record_digest="b" * 64,
    )


def component_entry(snapshot, identity):
    return next(
        item for item in snapshot["components"]
        if item["component_id"] == identity
    )


def domain_entry(snapshot, domain):
    return next(
        item for item in snapshot["domains"]
        if item["domain"] == domain.value
    )


def assert_boundary(snapshot):
    assert all(
        snapshot[field] is False
        for field in AUTHORITY_FIELDS
    )


def component_inventory(client, key):
    response = client.get(
        API + "/components",
        headers={"X-API-Key": key},
    )

    assert response.status_code == 200

    payload = response.json()

    return {
        scope: {
            item["component_id"]: item
            for item in payload[scope]["data"]["components"]
        }
        for scope in ("live", "persisted")
    }


@pytest.mark.parametrize("identity", COMPONENT_IDS)
@pytest.mark.parametrize("domain", REQUIRED_DOMAINS)
def test_domain_evidence_flows_through_actual_runtime(
    runtime, identity, domain
):
    state, client, key = runtime

    before = component_inventory(client, key)

    def provider(component):
        if component.component_id != identity:
            return ()

        return (observation(component, domain),)

    reader = Layer1MonitoringReader(
        state.component_manager,
        observation_provider=provider,
    )

    snapshot = reader.snapshot()

    assert snapshot["read_only"] is True
    assert snapshot["provider_configured"] is True
    assert snapshot["observed_components"] == 4
    assert snapshot["component_inventory_complete"] is True

    assert_boundary(snapshot)

    selected = component_entry(
        snapshot, identity
    )["observations"]

    assert selected["complete"] is False
    assert selected["state"] == "INDETERMINATE"
    assert len(selected["missing_domains"]) == 6

    assert_boundary(selected)

    evidence = domain_entry(selected, domain)

    assert evidence["present"] is True
    assert evidence["origin"] == "SYNTHETIC"
    assert evidence["state"] == "EVIDENCE_CONSISTENT"

    assert selected["contains_synthetic_evidence"] is True

    for item in snapshot["components"]:
        if item["component_id"] == identity:
            continue

        other = item["observations"]

        assert other["complete"] is False
        assert len(other["missing_domains"]) == 7

        assert_boundary(other)

    after = component_inventory(client, key)

    assert len(before["live"]) == 32
    assert len(before["persisted"]) == 32
    assert after == before


@pytest.mark.parametrize("identity", COMPONENT_IDS)
@pytest.mark.parametrize(
    "origin",
    (
        ObservationOrigin.SYNTHETIC,
        ObservationOrigin.SUPPLIED,
    ),
)
def test_complete_evidence_never_grants_authority(
    runtime, identity, origin
):
    state, client, key = runtime

    before = component_inventory(client, key)

    def provider(component):
        if component.component_id != identity:
            return ()

        return tuple(
            observation(component, domain, origin=origin)
            for domain in REQUIRED_DOMAINS
        )

    snapshot = Layer1MonitoringReader(
        state.component_manager,
        observation_provider=provider,
    ).snapshot()

    selected = component_entry(
        snapshot, identity
    )["observations"]

    assert selected["complete"] is True
    assert selected["missing_domains"] == []
    assert selected["state"] == "EVIDENCE_CONSISTENT"

    assert selected["contains_synthetic_evidence"] is (
        origin is ObservationOrigin.SYNTHETIC
    )

    assert all(
        item["present"] is True
        and item["origin"] == origin.value
        for item in selected["domains"]
    )

    assert_boundary(snapshot)
    assert_boundary(selected)

    assert component_inventory(client, key) == before


@pytest.mark.parametrize("domain", REQUIRED_DOMAINS)
def test_expired_observation_remains_stale(
    runtime, domain
):
    state, _, _ = runtime

    def provider(component):
        return (
            observation(
                component,
                domain,
                age=MAX_OBSERVATION_AGE
                    + timedelta(seconds=10),
            ),
        )

    reader = Layer1MonitoringReader(
        state.component_manager,
        observation_provider=provider,
    )

    snapshot = reader.snapshot()

    for item in snapshot["components"]:
        selected = item["observations"]

        assert selected["state"] == "STALE"

        evidence = domain_entry(selected, domain)

        assert evidence["present"] is True
        assert evidence["state"] == "STALE"

        assert_boundary(selected)

    assert_boundary(snapshot)


@pytest.mark.parametrize(
    "defect",
    (
        "future",
        "generation",
        "formation",
        "identity",
        "duplicate",
        "invalid_object",
        "invalid_container",
        "provider_failure",
    ),
)
@pytest.mark.parametrize("identity", COMPONENT_IDS)
def test_invalid_evidence_isolated_to_affected_component(
    runtime, defect, identity
):
    state, client, key = runtime

    before = component_inventory(client, key)

    def provider(component):
        if component.component_id != identity:
            return (
                observation(
                    component,
                    ObservationDomain.HEALTH,
                ),
            )

        item = observation(
            component,
            ObservationDomain.HEALTH,
        )

        if defect == "future":
            return (
                replace(
                    item,
                    observed_at=datetime.now(timezone.utc)
                        + timedelta(hours=1),
                ),
            )

        if defect == "generation":
            return (
                replace(
                    item,
                    component_generation=
                        item.component_generation + 1,
                ),
            )

        if defect == "formation":
            return (
                replace(
                    item,
                    formation=(
                        "secondary"
                        if item.formation == "primary"
                        else "primary"
                    ),
                ),
            )

        if defect == "identity":
            return (
                replace(
                    item,
                    component_id="unrelated-component",
                ),
            )

        if defect == "duplicate":
            return (item, item)

        if defect == "invalid_object":
            return ({"domain": "HEALTH"},)

        if defect == "invalid_container":
            return [item]

        if defect == "provider_failure":
            raise RuntimeError(
                "private synthetic provider failure"
            )

        raise AssertionError("Unknown validation defect")

    snapshot = Layer1MonitoringReader(
        state.component_manager,
        observation_provider=provider,
    ).snapshot()

    assert snapshot["status"] == "partial"
    assert snapshot["observed_components"] == 4

    affected = component_entry(snapshot, identity)

    assert affected["observations"] is None
    assert affected["error"] == (
        "LAYER1_OBSERVATION_SOURCE_UNAVAILABLE"
    )

    for item in snapshot["components"]:
        if item["component_id"] == identity:
            continue

        assert item["error"] is None

        other = item["observations"]

        assert domain_entry(
            other, ObservationDomain.HEALTH
        )["present"] is True

        assert_boundary(other)

    assert "private synthetic provider failure" not in str(
        snapshot
    )

    assert_boundary(snapshot)

    assert component_inventory(client, key) == before


@pytest.mark.parametrize(
    "endpoint",
    ("layer1", "health", "components", "acrr"),
)
@pytest.mark.parametrize(
    "authentication",
    ("missing", "incorrect", "duplicate"),
)
def test_cross_endpoint_authentication_rejection(
    runtime, endpoint, authentication
):
    _, client, key = runtime

    if authentication == "missing":
        headers = []

    elif authentication == "incorrect":
        headers = [
            ("X-API-Key", "incorrect-test-key")
        ]

    else:
        headers = [
            ("X-API-Key", key),
            ("X-API-Key", key),
        ]

    response = client.get(
        API + "/" + endpoint,
        headers=headers,
    )

    assert response.status_code == 401
    assert response.headers["Cache-Control"] == "no-store"

    assert key not in response.text


@pytest.mark.parametrize(
    "method",
    ("POST", "PUT", "PATCH", "DELETE"),
)
def test_layer1_api_cannot_mutate_runtime(
    runtime, method
):
    _, client, key = runtime

    before = component_inventory(client, key)

    response = client.request(
        method,
        API + "/layer1",
        headers={"X-API-Key": key},
    )

    assert response.status_code == 405

    assert component_inventory(client, key) == before


def test_default_runtime_has_no_fabricated_observations(
    runtime
):
    _, client, key = runtime

    before = component_inventory(client, key)

    response = client.get(
        API + "/layer1",
        headers={"X-API-Key": key},
    )

    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store"

    snapshot = response.json()

    assert snapshot["status"] == "not_configured"
    assert snapshot["provider_configured"] is False
    assert snapshot["observed_components"] == 4
    assert snapshot["component_inventory_complete"] is True

    assert_boundary(snapshot)

    for item in snapshot["components"]:
        selected = item["observations"]

        assert selected["state"] == "INDETERMINATE"
        assert selected["complete"] is False
        assert len(selected["missing_domains"]) == 7

        assert_boundary(selected)

        assert all(
            entry["present"] is False
            and entry["origin"] is None
            and entry["observation_id"] is None
            and entry["observed_at"] is None
            and entry["state"] == "INDETERMINATE"
            for entry in selected["domains"]
        )

    assert component_inventory(client, key) == before


def test_provider_receives_detached_component(
    runtime
):
    state, client, key = runtime

    before = component_inventory(client, key)

    def provider(component):
        item = observation(
            component,
            ObservationDomain.HEALTH,
        )

        component.component_generation += 1

        return (item,)

    snapshot = Layer1MonitoringReader(
        state.component_manager,
        observation_provider=provider,
    ).snapshot()

    assert snapshot["status"] == "available"

    for item in snapshot["components"]:
        identity = item["component_id"]

        assert item["component_generation"] == (
            before["persisted"][identity]
                  ["component_generation"]
        )

        assert item["error"] is None

        assert_boundary(item["observations"])

    assert component_inventory(client, key) == before


def test_repeated_collection_does_not_refresh_evidence_time(
    runtime
):
    state, _, _ = runtime

    components = state.component_manager.components

    observations = {
        identity: observation(
            components[identity],
            ObservationDomain.HEALTH,
        )
        for identity in COMPONENT_IDS
    }

    reader = Layer1MonitoringReader(
        state.component_manager,
        observation_provider=lambda component: (
            observations[component.component_id],
        ),
    )

    first = reader.snapshot()
    second = reader.snapshot()

    for identity in COMPONENT_IDS:
        first_snapshot = component_entry(
            first, identity
        )["observations"]

        second_snapshot = component_entry(
            second, identity
        )["observations"]

        first_domain = domain_entry(
            first_snapshot,
            ObservationDomain.HEALTH,
        )

        second_domain = domain_entry(
            second_snapshot,
            ObservationDomain.HEALTH,
        )

        assert first_domain["observed_at"] == (
            second_domain["observed_at"]
        )

        assert first_domain["observation_id"] == (
            second_domain["observation_id"]
        )

        assert_boundary(second_snapshot)


def test_complete_provider_failure_is_fail_closed(
    runtime
):
    state, client, key = runtime

    before = component_inventory(client, key)

    def provider(component):
        raise RuntimeError(
            "private synthetic provider exception"
        )

    snapshot = Layer1MonitoringReader(
        state.component_manager,
        observation_provider=provider,
    ).snapshot()

    assert snapshot["status"] == "unavailable"
    assert snapshot["observed_components"] == 4

    assert all(
        item["observations"] is None
        and item["error"] == (
            "LAYER1_OBSERVATION_SOURCE_UNAVAILABLE"
        )
        for item in snapshot["components"]
    )

    assert "private synthetic provider exception" not in str(
        snapshot
    )

    assert_boundary(snapshot)

    assert component_inventory(client, key) == before
