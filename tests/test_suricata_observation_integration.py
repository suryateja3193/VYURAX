"""Permanent Suricata observation-integration regression tests."""

from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone

import pytest

from backend.app.models.health_models import (
    HealthObservation,
    HealthDomain,
    HealthState,
)

from backend.app.core.suricata_execution_boundary import (
    REQUIRED_CHECKS,
    SensorConfigurationReference,
    SensorBoundaryEvidence,
)

from backend.app.core.suricata_lifecycle import (
    ISOLATION_CHECKS,
    LaboratoryIdentityReference,
    LifecycleEvidence,
)

from backend.app.core.suricata_observation_integration import (
    SuricataObservationIntegration,
    TelemetryAssessmentState,
)

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
LIMIT = timedelta(seconds=60)
BOOT = "f9bd2873-1ded-4b5b-82cc-71390f19ad11"

REF = SensorConfigurationReference(
    component_id="L1-PRIMARY-ACTIVE",
    reference_id="laboratory-reference",
    executable_path="/usr/bin/suricata",
    executable_digest="a" * 64,
    configuration_path="/laboratory/suricata.yaml",
    configuration_digest="b" * 64,
    namespace="vyurax-test",
    interface="vyr-test",
    boot_id=BOOT,
)

LAB = LaboratoryIdentityReference(
    reference_fingerprint=REF.fingerprint,
    boot_id=BOOT,
    namespace_inode=10001,
    interface_index=20,
)


def boundary(**changes):
    values = {
        "reference_fingerprint": REF.fingerprint,
        "component_id": REF.component_id,
        "observer_id": "laboratory-observer",
        "observed_at": NOW,
        "boot_id": BOOT,
        "executable_digest": REF.executable_digest,
        "configuration_digest": REF.configuration_digest,
        "namespace": REF.namespace,
        "interface": REF.interface,
        **{name: True for name in REQUIRED_CHECKS},
    }

    values.update(changes)
    return SensorBoundaryEvidence(**values)


def lifecycle(**changes):
    values = {
        "reference_fingerprint": REF.fingerprint,
        "component_id": REF.component_id,
        "observer_id": "laboratory-observer",
        "observed_at": NOW,
        "boot_id": BOOT,
        "namespace_inode": 10001,
        "host_namespace_inode": 10000,
        "interface_index": 20,
        "sensor_running": True,
        "sensor_pid": 12345,
        "sensor_namespace_inode": 10001,
        "process_start_ticks": 50000,
        **{name: True for name in ISOLATION_CHECKS},
    }

    values.update(changes)
    return LifecycleEvidence(**values)


def observation(**changes):
    values = {
        "component_id": REF.component_id,
        "observer_id": "laboratory-observer",
        "domain": HealthDomain.SURICATA,
        "state": HealthState.HEALTHY,
        "observed_at": NOW,
        "evidence_digest": "c" * 64,
    }

    values.update(changes)
    return HealthObservation(**values)


def assess(**changes):
    values = {
        "reference": REF,
        "laboratory": LAB,
        "boundary_evidence": boundary(),
        "lifecycle_evidence": lifecycle(),
        "health_observation": observation(),
        "evaluated_at": NOW,
        "max_age": LIMIT,
    }

    values.update(changes)

    return SuricataObservationIntegration.evaluate(**values)


def test_consistent_observation_has_no_authority():
    result = assess()

    assert result.state is (
        TelemetryAssessmentState.OBSERVATION_CONSISTENT
    )

    assert result.reasons == ()
    assert result.ingestion_authorized is False
    assert result.execution_authorized is False
    assert result.operational_evidence_authenticated is False
    assert result.automatic_recovery_authorized is False


def test_observation_identity_preserved():
    item = observation()
    result = assess(health_observation=item)

    assert result.observation_id == item.observation_id
    assert result.reference_fingerprint == REF.fingerprint
    assert result.component_id == REF.component_id


@pytest.mark.parametrize("name", ISOLATION_CHECKS)
def test_failed_isolation_blocks(name):
    result = assess(
        lifecycle_evidence=lifecycle(**{name: False})
    )

    assert result.state is TelemetryAssessmentState.BLOCKED
    assert result.ingestion_authorized is False


@pytest.mark.parametrize("name", ISOLATION_CHECKS)
def test_missing_isolation_is_indeterminate(name):
    result = assess(
        lifecycle_evidence=lifecycle(**{name: None})
    )

    assert result.state is TelemetryAssessmentState.INDETERMINATE


@pytest.mark.parametrize("name", REQUIRED_CHECKS)
def test_failed_boundary_blocks(name):
    result = assess(
        boundary_evidence=boundary(**{name: False})
    )

    assert result.state is TelemetryAssessmentState.BLOCKED


@pytest.mark.parametrize("name", REQUIRED_CHECKS)
def test_missing_boundary_is_indeterminate(name):
    result = assess(
        boundary_evidence=boundary(**{name: None})
    )

    assert result.state is TelemetryAssessmentState.INDETERMINATE


@pytest.mark.parametrize(
    "domain",
    [HealthDomain.FIREWALL, HealthDomain.CONFIGURATION],
)
def test_wrong_domain_blocks(domain):
    result = assess(
        health_observation=observation(domain=domain)
    )

    assert result.state is TelemetryAssessmentState.BLOCKED


def test_component_mismatch_blocks():
    result = assess(
        health_observation=observation(
            component_id="L1-SECONDARY-ACTIVE"
        )
    )

    assert result.state is TelemetryAssessmentState.BLOCKED


def test_observer_mismatch_blocks():
    result = assess(
        health_observation=observation(
            observer_id="another-observer"
        )
    )

    assert result.state is TelemetryAssessmentState.BLOCKED


def test_boundary_observer_mismatch_blocks():
    result = assess(
        boundary_evidence=boundary(
            observer_id="another-observer"
        )
    )

    assert result.state is TelemetryAssessmentState.BLOCKED


def test_missing_health_observation():
    result = assess(health_observation=None)

    assert result.state is TelemetryAssessmentState.INDETERMINATE
    assert result.observation_id is None


@pytest.mark.parametrize(
    "state",
    [HealthState.DEGRADED, HealthState.UNAVAILABLE],
)
def test_unhealthy_telemetry(state):
    result = assess(
        health_observation=observation(state=state)
    )

    assert result.state is (
        TelemetryAssessmentState.TELEMETRY_UNHEALTHY
    )

    assert result.automatic_recovery_authorized is False


def test_unknown_health():
    result = assess(
        health_observation=observation(
            state=HealthState.INDETERMINATE
        )
    )

    assert result.state is TelemetryAssessmentState.INDETERMINATE


@pytest.mark.parametrize(
    "age,expected",
    [
        (-1, TelemetryAssessmentState.BLOCKED),
        (0, TelemetryAssessmentState.OBSERVATION_CONSISTENT),
        (59, TelemetryAssessmentState.OBSERVATION_CONSISTENT),
        (60, TelemetryAssessmentState.OBSERVATION_CONSISTENT),
        (61, TelemetryAssessmentState.BLOCKED),
    ],
)
def test_observation_freshness(age, expected):
    result = assess(
        health_observation=observation(
            observed_at=NOW - timedelta(seconds=age)
        )
    )

    assert result.state is expected
    assert result.ingestion_authorized is False


def test_stopped_sensor():
    result = assess(
        lifecycle_evidence=lifecycle(
            sensor_running=False,
            sensor_pid=None,
            sensor_namespace_inode=None,
            process_start_ticks=None,
        )
    )

    assert result.state is TelemetryAssessmentState.SENSOR_STOPPED
    assert result.ingestion_authorized is False


def test_known_failure_overrides_missing_observation():
    result = assess(
        lifecycle_evidence=lifecycle(namespace_present=False),
        health_observation=None,
    )

    assert result.state is TelemetryAssessmentState.BLOCKED


def test_missing_namespace_does_not_authorize_ingestion():
    result = assess(
        lifecycle_evidence=lifecycle(
            namespace_present=False,
            namespace_inode=None,
        )
    )

    assert result.state is TelemetryAssessmentState.BLOCKED
    assert result.execution_authorized is False


@pytest.mark.parametrize(
    "value",
    [True, False, 1, "invalid", [], {}],
)
def test_invalid_observation_type(value):
    with pytest.raises(ValueError):
        assess(health_observation=value)


@pytest.mark.parametrize(
    "value",
    [None, True, 60, timedelta(0), timedelta(seconds=-1)],
)
def test_invalid_freshness_threshold(value):
    with pytest.raises(ValueError):
        assess(max_age=value)


@pytest.mark.parametrize(
    "value",
    [None, True, "now", datetime(2026, 1, 1)],
)
def test_invalid_evaluation_timestamp(value):
    with pytest.raises(ValueError):
        assess(evaluated_at=value)


def test_immutable_assessment():
    result = assess()

    with pytest.raises(FrozenInstanceError):
        result.state = TelemetryAssessmentState.BLOCKED


def test_deterministic_assessment():
    assert assess() == assess()


def test_no_operational_methods():
    for name in (
        "execute", "ingest", "ingest_file",
        "start_sensor", "recover", "rotate",
        "modify_network", "set_component_status",
    ):
        assert not hasattr(SuricataObservationIntegration, name)
