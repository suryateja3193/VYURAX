"""Permanent read-only Layer 1 monitoring regression."""

import json
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from fastapi.testclient import TestClient

from backend.app.core.component_manager import (
    ComponentManager,
    ComponentRole,
    ComponentStatus,
    Formation,
    SecurityComponent,
)

from backend.app.core.layer1_monitoring import (
    Layer1MonitoringReader,
    EXPECTED_COMPONENT_IDS,
)

from backend.app.core.monitoring_service import MonitoringService

from backend.app.core.runtime_observation_integration import (
    ObservationDomain,
    ObservationOrigin,
    ObservationState,
    RuntimeObservation,
)

from backend.app.main import create_app
from backend.app.runtime import create_runtime_app


ENDPOINT = "/api/v1/monitoring/layer1"
TEST_KEY = "isolated-test-monitoring-key"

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


def make_components():
    components = {}

    for formation in Formation:
        prefix = f"L1-{formation.value.upper()}"

        active_id = prefix + "-ACTIVE"
        standby_id = prefix + "-STANDBY"

        for component_id, role in (
            (active_id, ComponentRole.ACTIVE),
            (standby_id, ComponentRole.STANDBY),
        ):
            components[component_id] = SecurityComponent(
                component_id=component_id,
                formation=formation,
                layer_id=1,
                function="perimeter-security",
                role=role,
                status=ComponentStatus.HEALTHY,
                standby_for=(
                    active_id
                    if role is ComponentRole.STANDBY
                    else None
                ),
                config_verified=True,
                component_generation=10,
            )

    return components


def manager():
    components = make_components()

    return SimpleNamespace(
        components=components,
        get_component=components.get,
    )


def service(provider=None, component_manager=None):
    return MonitoringService(
        component_manager=component_manager or manager(),
        aslfr_engine=object(),
        rotation_coordinator=SimpleNamespace(
            get_all_states=lambda: {},
        ),
        cadr_engine=SimpleNamespace(
            get_monitoring_snapshot=lambda: {},
        ),
        integration_engine=object(),
        layer1_observation_provider=provider,
    )


def make_observation(
    component,
    domain=ObservationDomain.HEALTH,
    *,
    origin=ObservationOrigin.SUPPLIED,
    state=ObservationState.EVIDENCE_CONSISTENT,
    observed_at=None,
):
    return RuntimeObservation(
        domain=domain,
        origin=origin,
        state=state,
        formation=component.formation.value,
        layer_id=1,
        component_id=component.component_id,
        component_generation=component.component_generation,
        observer_id="isolated-test-observer",
        observed_at=observed_at or datetime.now(timezone.utc),
        assessment_digest="a" * 64,
        record_digest="b" * 64,
    )


def full_provider(component):
    return tuple(
        make_observation(component, domain)
        for domain in ObservationDomain
    )


def test_default_inventory():
    result = service().get_layer1()

    assert result["status"] == "not_configured"
    assert result["provider_configured"] is False
    assert result["component_inventory_complete"] is True
    assert result["observed_components"] == 4
    assert result["missing_component_ids"] == []

    assert {
        item["component_id"]
        for item in result["components"]
    } == EXPECTED_COMPONENT_IDS


def test_default_observations_not_fabricated():
    result = service().get_layer1()

    for item in result["components"]:
        snapshot = item["observations"]

        assert snapshot["state"] == "INDETERMINATE"
        assert snapshot["complete"] is False
        assert len(snapshot["missing_domains"]) == 7

        assert all(
            domain["present"] is False
            for domain in snapshot["domains"]
        )


def test_both_formations_represented():
    result = service().get_layer1()

    assert {
        item["formation"]
        for item in result["components"]
    } == {"primary", "secondary"}


def test_active_and_standby_represented():
    result = service().get_layer1()

    assert sum(
        item["role"] == "active"
        for item in result["components"]
    ) == 2

    assert sum(
        item["role"] == "standby"
        for item in result["components"]
    ) == 2


def test_component_generation_preserved():
    result = service().get_layer1()

    for item in result["components"]:
        assert item["component_generation"] == 10

        assert (
            item["observations"]["component_generation"]
            == 10
        )


def test_full_supplied_provider():
    result = service(full_provider).get_layer1()

    assert result["status"] == "available"

    for item in result["components"]:
        snapshot = item["observations"]

        assert snapshot["complete"] is True
        assert snapshot["state"] == "EVIDENCE_CONSISTENT"

        assert all(
            domain["origin"] == "SUPPLIED"
            for domain in snapshot["domains"]
        )

        assert snapshot["operational_status_verified"] is False


@pytest.mark.parametrize("domain", tuple(ObservationDomain))
def test_domain_observation_bridge(domain):
    result = service(
        lambda component: (
            make_observation(component, domain),
        )
    ).get_layer1()

    for item in result["components"]:
        records = item["observations"]["domains"]

        present = [
            record for record in records
            if record["present"]
        ]

        assert len(present) == 1
        assert present[0]["domain"] == domain.value


@pytest.mark.parametrize("domain", tuple(ObservationDomain))
def test_synthetic_origin_preserved(domain):
    result = service(
        lambda component: (
            make_observation(
                component,
                domain,
                origin=ObservationOrigin.SYNTHETIC,
            ),
        )
    ).get_layer1()

    for item in result["components"]:
        assert (
            item["observations"]["contains_synthetic_evidence"]
            is True
        )

        assert item["observations"]["evidence_authenticated"] is False


@pytest.mark.parametrize(
    "state",
    [
        ObservationState.BLOCKED,
        ObservationState.UNAVAILABLE,
        ObservationState.DEGRADED,
        ObservationState.INDETERMINATE,
    ],
)
def test_domain_assessment_state_preserved(state):
    result = service(
        lambda component: (
            make_observation(component, state=state),
        )
    ).get_layer1()

    for item in result["components"]:
        record = item["observations"]["domains"][0]

        assert record["state"] == state.value


def test_expired_evidence_is_not_refreshed():
    old = datetime.now(timezone.utc) - timedelta(minutes=6)

    result = service(
        lambda component: (
            make_observation(component, observed_at=old),
        )
    ).get_layer1()

    for item in result["components"]:
        record = item["observations"]["domains"][0]

        assert record["state"] == "STALE"
        assert record["observed_at"] == old.isoformat()


def test_provider_receives_detached_component():
    source_manager = manager()

    def provider(component):
        component.component_generation += 1
        return ()

    result = service(
        provider,
        source_manager,
    ).get_layer1()

    assert result["status"] == "available"

    assert all(
        component.component_generation == 10
        for component in source_manager.components.values()
    )


def test_provider_failure_is_sanitized_and_isolated():
    def provider(component):
        if component.formation is Formation.PRIMARY:
            raise RuntimeError("PRIVATE-DATABASE-PATH")

        return full_provider(component)

    result = service(provider).get_layer1()

    assert result["status"] == "partial"

    assert "PRIVATE-DATABASE-PATH" not in json.dumps(result)

    for item in result["components"]:
        if item["formation"] == "primary":
            assert item["observations"] is None
            assert item["error"] == (
                "LAYER1_OBSERVATION_SOURCE_UNAVAILABLE"
            )

        else:
            assert item["observations"]["complete"] is True


@pytest.mark.parametrize(
    "invalid",
    [None, [], {}, "invalid", 1, True, (None,)],
)
def test_malformed_provider_results_are_isolated(invalid):
    result = service(
        lambda component: invalid
    ).get_layer1()

    assert result["status"] == "unavailable"

    assert all(
        item["observations"] is None
        for item in result["components"]
    )


@pytest.mark.parametrize(
    "field,value",
    [
        ("component_id", "different-component"),
        ("component_generation", 11),
    ],
)
def test_cross_scope_evidence_isolated(field, value):
    result = service(
        lambda component: (
            replace(
                make_observation(component),
                **{field: value},
            ),
        )
    ).get_layer1()

    assert result["status"] == "unavailable"


def test_duplicate_domain_rejected():
    def provider(component):
        item = make_observation(component)
        return (item, item)

    result = service(provider).get_layer1()

    assert result["status"] == "unavailable"


def test_future_evidence_rejected():
    result = service(
        lambda component: (
            make_observation(
                component,
                observed_at=(
                    datetime.now(timezone.utc)
                    + timedelta(minutes=1)
                ),
            ),
        )
    ).get_layer1()

    assert result["status"] == "unavailable"


@pytest.mark.parametrize("field", AUTHORITY_FIELDS)
@pytest.mark.parametrize("provider", [None, full_provider])
def test_authority_never_granted(field, provider):
    result = service(provider).get_layer1()

    assert result[field] is False

    for item in result["components"]:
        assert item["observations"][field] is False


def test_raw_evidence_excluded():
    result = service(full_provider).get_layer1()
    encoded = json.dumps(result)

    assert "a" * 64 not in encoded
    assert "b" * 64 not in encoded
    assert "isolated-test-observer" not in encoded


def test_missing_component_explicit():
    source_manager = manager()

    del source_manager.components["L1-PRIMARY-STANDBY"]

    result = service(
        component_manager=source_manager
    ).get_layer1()

    assert result["status"] == "partial"
    assert result["component_inventory_complete"] is False
    assert result["missing_component_ids"] == [
        "L1-PRIMARY-STANDBY"
    ]


def test_empty_inventory_unavailable():
    source_manager = manager()
    source_manager.components.clear()

    result = service(
        component_manager=source_manager
    ).get_layer1()

    assert result["status"] == "unavailable"
    assert result["observed_components"] == 0


def test_bad_inventory_sanitized():
    source_manager = manager()
    source_manager.components = "PRIVATE-INVENTORY"

    result = service(
        component_manager=source_manager
    ).get_layer1()

    assert result["status"] == "unavailable"
    assert "PRIVATE-INVENTORY" not in json.dumps(result)


@pytest.mark.parametrize("provider", [1, {}, [], "invalid"])
def test_invalid_provider_configuration(provider):
    with pytest.raises(TypeError):
        service(provider)


def test_payload_detached():
    monitoring = service(full_provider)

    first = monitoring.get_layer1()

    first["components"].clear()
    first["operational_execution_authorized"] = True

    second = monitoring.get_layer1()

    assert len(second["components"]) == 4
    assert second["operational_execution_authorized"] is False


def test_legacy_health_accounting_unchanged():
    result = service().get_health()

    assert result["total_sources"] == 6
    assert "layer1" not in result["sources"]


def test_legacy_overview_shape_unchanged():
    result = service().get_overview()

    assert set(result) == {
        "collected_at",
        "components",
        "formations",
        "aslfr",
        "cadr",
        "events",
        "firewall_audit",
    }


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"X-API-Key": "incorrect-test-key"},
        [
            ("X-API-Key", TEST_KEY),
            ("X-API-Key", TEST_KEY),
        ],
    ],
)
def test_api_rejects_invalid_authentication(headers):
    app = create_app(
        monitoring_service=service(),
        monitoring_api_key=TEST_KEY,
    )

    with TestClient(app) as client:
        response = client.get(ENDPOINT, headers=headers)

    assert response.status_code == 401
    assert response.headers["cache-control"] == "no-store"


def test_api_without_configured_authentication(monkeypatch):
    monkeypatch.delenv(
        "VYURAX_MONITORING_API_KEY",
        raising=False,
    )

    app = create_app(monitoring_service=service())

    with TestClient(app) as client:
        response = client.get(ENDPOINT)

    assert response.status_code == 503
    assert response.headers["cache-control"] == "no-store"


def test_api_without_monitoring_service():
    app = create_app(monitoring_api_key=TEST_KEY)

    with TestClient(app) as client:
        response = client.get(
            ENDPOINT,
            headers={"X-API-Key": TEST_KEY},
        )

    assert response.status_code == 503
    assert response.headers["cache-control"] == "no-store"


def test_authenticated_api_snapshot():
    app = create_app(
        monitoring_service=service(full_provider),
        monitoring_api_key=TEST_KEY,
    )

    with TestClient(app) as client:
        response = client.get(
            ENDPOINT,
            headers={"X-API-Key": TEST_KEY},
        )

    assert response.status_code == 200

    payload = response.json()

    assert payload["observed_components"] == 4
    assert payload["read_only"] is True

    assert TEST_KEY not in response.text

    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"
    assert response.headers["expires"] == "0"


@pytest.mark.parametrize(
    "method", ["POST", "PUT", "PATCH", "DELETE"]
)
def test_observation_endpoint_read_only(method):
    app = create_app(
        monitoring_service=service(),
        monitoring_api_key=TEST_KEY,
    )

    with TestClient(app) as client:
        response = client.request(
            method,
            ENDPOINT,
            headers={"X-API-Key": TEST_KEY},
        )

    assert response.status_code == 405


def test_actual_runtime_bootstrap_integration(tmp_path):
    database = tmp_path / "layer1-monitoring-runtime.sqlite3"

    app = create_runtime_app(
        database_path=database,
        event_shared_secret=b"x" * 32,
        monitoring_api_key=TEST_KEY,
    )

    with TestClient(app) as client:
        response = client.get(
            ENDPOINT,
            headers={"X-API-Key": TEST_KEY},
        )

        assert response.status_code == 200

        payload = response.json()

        assert payload["observed_components"] == 4
        assert payload["component_inventory_complete"] is True
        assert payload["status"] == "not_configured"

        assert len(
            app.state.runtime.component_manager.components
        ) == 32

        assert payload["operational_status_verified"] is False

    assert database.is_file()
