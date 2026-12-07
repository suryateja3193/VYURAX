
"""Controlled Layer 1 recovery integration regression.

Logical recovery is exercised only against disposable SQLite databases.
Synthetic callbacks do not establish operational verification.
"""

import secrets

from datetime import datetime, timedelta, timezone

import pytest

from fastapi.testclient import TestClient

from backend.app.runtime import create_runtime_app
from backend.app.core.component_manager import (
    ComponentRole,
    ComponentStatus,
)
from backend.app.core.cadr_engine import (
    CADREngine,
    DefensiveStrategy,
    RotationStatus,
)
from backend.app.core.policy_validator import (
    PolicyRule,
    PolicyValidator,
)
from backend.app.core.layer1_monitoring import (
    Layer1MonitoringReader,
)
from backend.app.core.runtime_observation_integration import (
    ObservationDomain,
    ObservationOrigin,
    ObservationState,
    RuntimeObservation,
)
from backend.app.core.trust_generation import (
    TrustGenerationContext,
)
from backend.app.models.acrr_models import (
    RemediationRecord,
    RemediationState,
)


API = "/api/v1/monitoring"

FORMATIONS = ("primary", "secondary")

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


@pytest.fixture
def runtime_factory(tmp_path):
    database = tmp_path / "isolated-recovery.sqlite3"
    secret = secrets.token_bytes(32)
    key = secrets.token_hex(32)

    def create():
        return create_runtime_app(
            database_path=database,
            event_shared_secret=secret,
            monitoring_api_key=key,
        )

    return create, key


def identities(formation):
    prefix = f"L1-{formation.upper()}"
    return prefix + "-ACTIVE", prefix + "-STANDBY"


def inventory(runtime):
    return runtime.component_manager.components


def fail_component(runtime, identity, status):
    manager = runtime.component_manager
    original = manager.get_component_snapshot(identity)

    return manager.update_component_status(
        identity,
        status,
        expected_generation=original.component_generation,
    )


def monitor(client, key, endpoint):
    response = client.get(
        API + "/" + endpoint,
        headers={"X-API-Key": key},
    )

    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store"

    return response.json()


def assert_boundary(snapshot):
    assert all(
        snapshot[field] is False
        for field in AUTHORITY_FIELDS
    )


def component_rows(snapshot):
    return {
        item["component_id"]: item
        for item in snapshot["components"]
    }


def assert_monitoring_consistent(runtime, client, key):
    snapshot = monitor(client, key, "layer1")
    components = inventory(runtime)

    assert snapshot["observed_components"] == 4
    assert snapshot["component_inventory_complete"] is True
    assert snapshot["read_only"] is True
    assert snapshot["provider_configured"] is False

    assert_boundary(snapshot)

    for item in snapshot["components"]:
        current = components[item["component_id"]]

        assert item["role"] == current.role.value
        assert item["formation"] == current.formation.value

        assert item["component_generation"] == (
            current.component_generation
        )

        assert_boundary(item["observations"])

    persisted = monitor(client, key, "components")

    live_rows = component_rows(
        persisted["live"]["data"]
    )

    durable_rows = component_rows(
        persisted["persisted"]["data"]
    )

    assert set(live_rows) == set(components)
    assert set(durable_rows) == set(components)

    for identity, current in components.items():
        for row in (
            live_rows[identity],
            durable_rows[identity],
        ):
            assert row["role"] == current.role.value
            assert row["status"] == current.status.value
            assert row["standby_for"] == current.standby_for
            assert row["config_verified"] == current.config_verified

        assert durable_rows[identity]["component_generation"] == (
            current.component_generation
        )


@pytest.mark.parametrize("formation", FORMATIONS)
@pytest.mark.parametrize(
    "status",
    (
        ComponentStatus.UNAVAILABLE,
        ComponentStatus.COMPROMISED,
        ComponentStatus.FENCED,
    ),
)
def test_recovery_persistence_and_restart(
    runtime_factory, formation, status
):
    create, key = runtime_factory
    app = create()

    active_id, standby_id = identities(formation)

    with TestClient(app) as client:
        runtime = app.state.runtime

        before = inventory(runtime)

        failed = fail_component(
            runtime, active_id, status
        )

        baseline = inventory(runtime)

        seen = []

        def health_check(component):
            seen.append(component.component_id)

            assert component.component_id == standby_id
            assert component.role is ComponentRole.ACTIVE
            assert component.status is ComponentStatus.HEALTHY

            return True

        promoted = runtime.aslfr_engine.failover(
            active_id,
            health_check=health_check,
        )

        after = inventory(runtime)

        assert seen == [standby_id]
        assert promoted.component_id == standby_id

        assert after[standby_id].role is ComponentRole.ACTIVE
        assert after[standby_id].standby_for is None

        assert after[active_id].role is ComponentRole.STANDBY
        assert after[active_id].standby_for == standby_id

        assert after[active_id].component_generation == (
            failed.component_generation + 1
        )

        assert after[standby_id].component_generation == (
            baseline[standby_id].component_generation + 1
        )

        if status in (
            ComponentStatus.COMPROMISED,
            ComponentStatus.FENCED,
        ):
            assert after[active_id].status is ComponentStatus.FENCED
            assert after[active_id].config_verified is False

        else:
            assert after[active_id].status is ComponentStatus.UNAVAILABLE

        for identity in before:
            if identity not in {active_id, standby_id}:
                assert after[identity] == before[identity]

        records = runtime.event_store.get_recovery_records()

        assert len(records) == 1

        record = records[0]

        assert record["state"] == "COMPLETED"
        assert record["formation"] == formation
        assert record["active_component_id"] == active_id
        assert record["standby_component_id"] == standby_id

        assert_monitoring_consistent(runtime, client, key)

        saved_components = after
        saved_recoveries = records

    restarted = create()

    with TestClient(restarted) as client:
        runtime = restarted.state.runtime

        assert inventory(runtime) == saved_components

        assert runtime.event_store.get_recovery_records() == (
            saved_recoveries
        )

        assert_monitoring_consistent(runtime, client, key)


@pytest.mark.parametrize("formation", FORMATIONS)
@pytest.mark.parametrize(
    "failure",
    ("false", "none", "integer", "exception"),
)
@pytest.mark.parametrize(
    "status",
    (
        ComponentStatus.UNAVAILABLE,
        ComponentStatus.COMPROMISED,
    ),
)
def test_failed_replacement_preserves_roles(
    runtime_factory, formation, failure, status
):
    create, key = runtime_factory
    app = create()

    active_id, standby_id = identities(formation)

    with TestClient(app) as client:
        runtime = app.state.runtime

        fail_component(runtime, active_id, status)

        baseline = inventory(runtime)

        def health_check(component):
            assert component.component_id == standby_id

            if failure == "exception":
                raise RuntimeError("Synthetic health failure")

            return {
                "false": False,
                "none": None,
                "integer": 1,
            }[failure]

        with pytest.raises(
            RuntimeError,
            match="health check failed",
        ):
            runtime.aslfr_engine.failover(
                active_id,
                health_check=health_check,
            )

        current = inventory(runtime)

        assert current[active_id].role is ComponentRole.ACTIVE
        assert current[standby_id] == baseline[standby_id]

        if status is ComponentStatus.COMPROMISED:
            assert current[active_id].status is ComponentStatus.FENCED
            assert current[active_id].config_verified is False

        else:
            assert current[active_id] == baseline[active_id]

        for identity in current:
            if identity != active_id:
                assert current[identity] == baseline[identity]

        records = runtime.event_store.get_recovery_records()

        assert len(records) == 1
        assert records[0]["state"] == "ABORTED"

        assert_monitoring_consistent(runtime, client, key)

        saved_components = current
        saved_recoveries = records

    restarted = create()

    with TestClient(restarted) as client:
        runtime = restarted.state.runtime

        assert inventory(runtime) == saved_components

        assert runtime.event_store.get_recovery_records() == (
            saved_recoveries
        )

        assert_monitoring_consistent(runtime, client, key)


def make_observation(component, domain):
    return RuntimeObservation(
        domain=domain,
        origin=ObservationOrigin.SYNTHETIC,
        state=ObservationState.EVIDENCE_CONSISTENT,
        formation=component.formation.value,
        layer_id=1,
        component_id=component.component_id,
        component_generation=component.component_generation,
        observer_id="recovery-validation-observer",
        observed_at=(
            datetime.now(timezone.utc)
            - timedelta(seconds=5)
        ),
        assessment_digest="a" * 64,
        record_digest="b" * 64,
    )


@pytest.mark.parametrize("formation", FORMATIONS)
@pytest.mark.parametrize("domain", tuple(ObservationDomain))
def test_pre_recovery_evidence_rejected_after_promotion(
    runtime_factory, formation, domain
):
    create, key = runtime_factory
    app = create()

    active_id, standby_id = identities(formation)

    with TestClient(app) as client:
        runtime = app.state.runtime

        fail_component(
            runtime,
            active_id,
            ComponentStatus.UNAVAILABLE,
        )

        previous = inventory(runtime)

        old_observation = make_observation(
            previous[standby_id], domain
        )

        runtime.aslfr_engine.failover(
            active_id,
            health_check=lambda component: True,
        )

        before_monitoring = inventory(runtime)

        def stale_provider(component):
            if component.component_id == standby_id:
                return (old_observation,)

            return ()

        snapshot = Layer1MonitoringReader(
            runtime.component_manager,
            observation_provider=stale_provider,
        ).snapshot()

        rows = component_rows(snapshot)
        selected = rows[standby_id]

        assert snapshot["status"] == "partial"
        assert selected["observations"] is None

        assert selected["error"] == (
            "LAYER1_OBSERVATION_SOURCE_UNAVAILABLE"
        )

        assert selected["role"] == "active"

        assert selected["component_generation"] == (
            old_observation.component_generation + 1
        )

        assert_boundary(snapshot)

        def fresh_provider(component):
            if component.component_id == standby_id:
                return (
                    make_observation(component, domain),
                )

            return ()

        refreshed = Layer1MonitoringReader(
            runtime.component_manager,
            observation_provider=fresh_provider,
        ).snapshot()

        fresh = component_rows(refreshed)[standby_id]

        assert fresh["error"] is None

        observation = fresh["observations"]

        assert observation["complete"] is False

        assert observation["contains_synthetic_evidence"] is True

        assert_boundary(observation)
        assert_boundary(refreshed)

        assert inventory(runtime) == before_monitoring

        assert_monitoring_consistent(runtime, client, key)


@pytest.mark.parametrize("formation", FORMATIONS)
@pytest.mark.parametrize(
    "outcome",
    ("success", "health_failure", "policy_rejection"),
)
def test_recovery_and_logical_rotation_preserve_components(
    runtime_factory, formation, outcome
):
    create, key = runtime_factory
    app = create()

    active_id, standby_id = identities(formation)

    with TestClient(app) as client:
        runtime = app.state.runtime

        fail_component(
            runtime,
            active_id,
            ComponentStatus.UNAVAILABLE,
        )

        runtime.aslfr_engine.failover(
            active_id,
            health_check=lambda component: True,
        )

        component_baseline = inventory(runtime)
        recovery_baseline = runtime.event_store.get_recovery_records()

        validator = PolicyValidator([
            PolicyRule(
                formation=formation,
                layer_id=1,
                allowed_enforcement_methods=frozenset({
                    "synthetic-policy",
                }),
            ),
        ])

        engine = CADREngine(validator)

        current = DefensiveStrategy(
            strategy_id="original",
            layer_id=1,
            formation=formation,
            enforcement_method="synthetic-policy",
            verified=True,
        )

        target = DefensiveStrategy(
            strategy_id="replacement",
            layer_id=1,
            formation=formation,
            enforcement_method=(
                "disallowed-policy"
                if outcome == "policy_rejection"
                else "synthetic-policy"
            ),
            verified=True,
        )

        engine.register_strategy(current)
        engine.register_strategy(target)
        engine.activate_initial_strategy("original")

        if outcome == "success":
            result = engine.rotate(
                "original",
                "replacement",
                health_check=lambda strategy: True,
            )

            assert result.strategy_id == "replacement"

            assert target.status is RotationStatus.ACTIVE
            assert current.status is RotationStatus.INACTIVE

            assert engine.rotation_history[-1].success is True

        elif outcome == "health_failure":
            with pytest.raises(RuntimeError):
                engine.rotate(
                    "original",
                    "replacement",
                    health_check=lambda strategy: False,
                )

            assert current.status is RotationStatus.ACTIVE
            assert target.status is RotationStatus.INACTIVE

            assert engine.rotation_history[-1].success is False

        else:
            with pytest.raises(
                ValueError,
                match="Policy validation failed",
            ):
                engine.rotate(
                    "original",
                    "replacement",
                    health_check=lambda strategy: True,
                )

            assert current.status is RotationStatus.ACTIVE
            assert target.status is RotationStatus.INACTIVE

        assert inventory(runtime) == component_baseline

        assert runtime.event_store.get_recovery_records() == (
            recovery_baseline
        )

        assert_monitoring_consistent(runtime, client, key)


@pytest.mark.parametrize("formation", FORMATIONS)
def test_remediation_claim_survives_restart_and_blocks_recovery(
    runtime_factory, formation
):
    create, key = runtime_factory
    app = create()

    active_id, standby_id = identities(formation)

    with TestClient(app) as client:
        runtime = app.state.runtime
        store = runtime.event_store

        fail_component(
            runtime,
            active_id,
            ComponentStatus.COMPROMISED,
        )

        runtime.aslfr_engine.failover(
            active_id,
            health_check=lambda component: True,
        )

        components = inventory(runtime)

        original = components[active_id]
        replacement = components[standby_id]

        assert original.status is ComponentStatus.FENCED
        assert original.config_verified is False

        recovery = store.get_recovery_records()[0]

        assert recovery["state"] == "COMPLETED"

        store.initialize_strategy_revision(formation, 1)

        revision = store.get_strategy_revision(
            formation, 1
        )

        store.advance_strategy_revision(
            formation,
            1,
            expected_generation=revision["strategy_generation"],
            active_strategy_id="synthetic-strategy",
            configuration_digest="a" * 64,
        )

        revision = store.get_strategy_revision(
            formation, 1
        )

        context = TrustGenerationContext(
            component_id=active_id,
            active_component_id=standby_id,
            formation=formation,
            layer_id=1,
            function=original.function,
            component_generation=original.component_generation,
            active_component_generation=(
                replacement.component_generation
            ),
            strategy_generation=revision["strategy_generation"],
            active_strategy_id="synthetic-strategy",
            strategy_configuration_digest="a" * 64,
            policy_version="synthetic-policy-v1",
        )

        timestamp = datetime.now(timezone.utc)

        record = RemediationRecord(
            remediation_id="controlled-remediation",
            recovery_id=recovery["recovery_id"],
            component_id=active_id,
            active_component_id=standby_id,
            formation=formation,
            layer_id=1,
            function=original.function,
            state=RemediationState.PREPARED,
            component_generation=original.component_generation,
            active_component_generation=(
                replacement.component_generation
            ),
            strategy_generation=revision["strategy_generation"],
            policy_version="synthetic-policy-v1",
            reason="Controlled recovery integration test",
            created_at=timestamp,
            updated_at=timestamp,
        )

        assert store.create_remediation_record(
            record,
            context,
            actor_id="controlled-validation-operator",
        ) is True

        assert store.get_remediation_record(
            record.remediation_id
        ) == record

        assert store.get_operation_restrictions(
            active_id
        ) == {active_id}

        with pytest.raises(
            (ValueError, PermissionError, RuntimeError)
        ):
            runtime.component_manager.assert_recovery_unrestricted(
                active_id, standby_id
            )

        assert inventory(runtime) == components

        saved_history = store.get_remediation_history(
            record.remediation_id
        )

        saved_recoveries = store.get_recovery_records()

        assert_monitoring_consistent(runtime, client, key)

    restarted = create()

    with TestClient(restarted) as client:
        runtime = restarted.state.runtime
        store = runtime.event_store

        assert inventory(runtime) == components

        assert store.get_remediation_record(
            record.remediation_id
        ) == record

        assert store.get_remediation_history(
            record.remediation_id
        ) == saved_history

        assert store.get_recovery_records() == saved_recoveries

        assert store.get_operation_restrictions(
            active_id
        ) == {active_id}

        with pytest.raises(
            (ValueError, PermissionError, RuntimeError)
        ):
            runtime.component_manager.assert_recovery_unrestricted(
                active_id, standby_id
            )

        assert_monitoring_consistent(runtime, client, key)
