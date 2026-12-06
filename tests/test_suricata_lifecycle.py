"""Permanent sensor lifecycle and isolation safeguard tests."""

from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone

import pytest

from backend.app.core.suricata_execution_boundary import (
    REQUIRED_CHECKS,
    SensorConfigurationReference,
    SensorBoundaryEvidence,
)
from backend.app.core.suricata_lifecycle import (
    ISOLATION_CHECKS,
    LaboratoryIdentityReference,
    LifecycleEvidence,
    LifecycleState,
    SensorLifecycleEvaluator,
)

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
LIMIT = timedelta(seconds=60)

BOOT = "f9bd2873-1ded-4b5b-82cc-71390f19ad11"
OTHER_BOOT = "a9bd2873-1ded-4b5b-82cc-71390f19ad11"


def reference():
    return SensorConfigurationReference(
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


def laboratory(**changes):
    values = {
        "reference_fingerprint": reference().fingerprint,
        "boot_id": BOOT,
        "namespace_inode": 10001,
        "interface_index": 20,
    }

    values.update(changes)

    return LaboratoryIdentityReference(**values)


def boundary(**changes):
    ref = reference()

    values = {
        "reference_fingerprint": ref.fingerprint,
        "component_id": ref.component_id,
        "observer_id": "laboratory-observer",
        "observed_at": NOW,
        "boot_id": BOOT,
        "executable_digest": ref.executable_digest,
        "configuration_digest": ref.configuration_digest,
        "namespace": ref.namespace,
        "interface": ref.interface,
        **{name: True for name in REQUIRED_CHECKS},
    }

    values.update(changes)

    return SensorBoundaryEvidence(**values)


def lifecycle(**changes):
    values = {
        "reference_fingerprint": reference().fingerprint,
        "component_id": reference().component_id,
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


def evaluate(item=None, lab=None, bounds=None, **changes):
    values = {
        "evaluated_at": NOW,
        "max_age": LIMIT,
    }

    values.update(changes)

    return SensorLifecycleEvaluator.evaluate(
        reference(),
        laboratory() if lab is None else lab,
        boundary() if bounds is None else bounds,
        lifecycle() if item is None else item,
        **values,
    )


def test_running_observation_never_authorizes_execution():
    result = evaluate()

    assert result.state is LifecycleState.RUNNING_OBSERVED
    assert result.reasons == ()
    assert result.execution_authorized is False
    assert result.isolation_independently_verified is False


def test_stopped_sensor():
    result = evaluate(lifecycle(
        sensor_running=False,
        sensor_pid=None,
        sensor_namespace_inode=None,
        process_start_ticks=None,
    ))

    assert result.state is LifecycleState.STOPPED_OBSERVED
    assert result.execution_authorized is False


@pytest.mark.parametrize("name", ISOLATION_CHECKS)
def test_failed_isolation_measurements(name):
    result = evaluate(lifecycle(**{name: False}))

    assert result.state is LifecycleState.BLOCKED
    assert result.execution_authorized is False


@pytest.mark.parametrize("name", ISOLATION_CHECKS)
def test_missing_isolation_measurements(name):
    result = evaluate(lifecycle(**{name: None}))

    assert result.state is LifecycleState.INDETERMINATE
    assert result.execution_authorized is False


@pytest.mark.parametrize("name", REQUIRED_CHECKS)
def test_boundary_failure_propagates(name):
    result = evaluate(bounds=boundary(**{name: False}))

    assert result.state is LifecycleState.BLOCKED


@pytest.mark.parametrize("name", REQUIRED_CHECKS)
def test_unknown_boundary_propagates(name):
    result = evaluate(bounds=boundary(**{name: None}))

    assert result.state is LifecycleState.INDETERMINATE


@pytest.mark.parametrize(
    "field,value",
    [
        ("reference_fingerprint", "c" * 64),
        ("component_id", "L1-SECONDARY-ACTIVE"),
        ("boot_id", OTHER_BOOT),
        ("namespace_inode", 99999),
        ("interface_index", 99),
        ("sensor_namespace_inode", 10000),
        ("host_namespace_inode", 10001),
    ],
)
def test_identity_mismatch_blocks(field, value):
    result = evaluate(lifecycle(**{field: value}))

    assert result.state is LifecycleState.BLOCKED


@pytest.mark.parametrize(
    "field",
    [
        "namespace_inode",
        "host_namespace_inode",
        "interface_index",
        "sensor_pid",
        "sensor_namespace_inode",
        "process_start_ticks",
        "sensor_running",
    ],
)
def test_missing_identity_is_indeterminate(field):
    result = evaluate(lifecycle(**{field: None}))

    assert result.state is LifecycleState.INDETERMINATE


@pytest.mark.parametrize(
    "field,value",
    [
        ("reference_fingerprint", "d" * 64),
        ("boot_id", OTHER_BOOT),
        ("namespace_inode", 99999),
        ("interface_index", 99),
    ],
)
def test_laboratory_reference_mismatch(field, value):
    result = evaluate(lab=laboratory(**{field: value}))

    assert result.state is LifecycleState.BLOCKED


@pytest.mark.parametrize(
    "age,expected",
    [
        (-1, LifecycleState.BLOCKED),
        (0, LifecycleState.RUNNING_OBSERVED),
        (59, LifecycleState.RUNNING_OBSERVED),
        (60, LifecycleState.RUNNING_OBSERVED),
        (61, LifecycleState.BLOCKED),
    ],
)
def test_lifecycle_freshness(age, expected):
    result = evaluate(lifecycle(
        observed_at=NOW - timedelta(seconds=age)
    ))

    assert result.state is expected


def test_stale_boundary_evidence():
    result = evaluate(bounds=boundary(
        observed_at=NOW - timedelta(seconds=61)
    ))

    assert result.state is LifecycleState.BLOCKED


def test_missing_namespace_blocks():
    result = evaluate(lifecycle(
        namespace_present=False,
        namespace_inode=None,
        interface_present=None,
        interface_index=None,
    ))

    assert result.state is LifecycleState.BLOCKED
    assert "NAMESPACE_PRESENT_FAILED" in result.reasons


def test_host_namespace_collision():
    result = evaluate(lifecycle(
        host_namespace_inode=10001
    ))

    assert result.state is LifecycleState.BLOCKED
    assert "HOST_NAMESPACE_COLLISION" in result.reasons


def test_failure_priority_over_unknown():
    result = evaluate(lifecycle(
        external_connectivity_excluded=False,
        peer_topology_verified=None,
    ))

    assert result.state is LifecycleState.BLOCKED
    assert "EXTERNAL_CONNECTIVITY_EXCLUDED_FAILED" in result.reasons
    assert "PEER_TOPOLOGY_VERIFIED_UNKNOWN" in result.reasons


@pytest.mark.parametrize(
    "field",
    [
        "namespace_inode",
        "host_namespace_inode",
        "interface_index",
        "sensor_pid",
        "sensor_namespace_inode",
        "process_start_ticks",
    ],
)
@pytest.mark.parametrize(
    "value", [True, False, 0, -1, "123", 1.5]
)
def test_invalid_process_or_namespace_identity(field, value):
    with pytest.raises(ValueError):
        lifecycle(**{field: value})


@pytest.mark.parametrize(
    "field", ["namespace_inode", "interface_index"]
)
@pytest.mark.parametrize(
    "value", [None, True, 0, -1, "20", 1.5]
)
def test_invalid_laboratory_identity(field, value):
    with pytest.raises(ValueError):
        laboratory(**{field: value})


@pytest.mark.parametrize(
    "field", (*ISOLATION_CHECKS, "sensor_running")
)
@pytest.mark.parametrize(
    "value", [0, 1, "true", [], {}]
)
def test_invalid_boolean_measurements(field, value):
    with pytest.raises(ValueError):
        lifecycle(**{field: value})


@pytest.mark.parametrize(
    "field", ["sensor_pid", "sensor_namespace_inode",
              "process_start_ticks"]
)
def test_stopped_sensor_rejects_process_identity(field):
    values = {
        "sensor_running": False,
        "sensor_pid": None,
        "sensor_namespace_inode": None,
        "process_start_ticks": None,
    }

    values[field] = 123

    with pytest.raises(ValueError):
        lifecycle(**values)


@pytest.mark.parametrize(
    "value", [None, True, "now", datetime(2026, 1, 1)]
)
def test_invalid_observation_timestamp(value):
    with pytest.raises(ValueError):
        lifecycle(observed_at=value)


@pytest.mark.parametrize(
    "value", [None, True, "now", datetime(2026, 1, 1)]
)
def test_invalid_evaluation_timestamp(value):
    with pytest.raises(ValueError):
        evaluate(evaluated_at=value)


@pytest.mark.parametrize(
    "value", [None, True, 60, timedelta(0), timedelta(seconds=-1)]
)
def test_invalid_freshness_threshold(value):
    with pytest.raises(ValueError):
        evaluate(max_age=value)


def test_immutable_laboratory_reference():
    item = laboratory()

    with pytest.raises(FrozenInstanceError):
        item.interface_index = 99


def test_immutable_lifecycle_evidence():
    item = lifecycle()

    with pytest.raises(FrozenInstanceError):
        item.sensor_pid = 99


def test_immutable_lifecycle_assessment():
    item = evaluate()

    with pytest.raises(FrozenInstanceError):
        item.state = LifecycleState.BLOCKED


def test_timezone_normalization():
    offset = timezone(timedelta(hours=5, minutes=30))

    result = evaluate(
        lifecycle(observed_at=NOW.astimezone(offset)),
        evaluated_at=NOW.astimezone(offset),
    )

    assert result.evaluated_at == NOW
    assert result.evaluated_at.tzinfo is timezone.utc


@pytest.mark.parametrize("value", [True, 1, {}, [], "invalid"])
def test_invalid_lifecycle_type(value):
    with pytest.raises(ValueError):
        evaluate(item=value)


@pytest.mark.parametrize("value", [True, 1, {}, [], "invalid"])
def test_invalid_laboratory_type(value):
    with pytest.raises(ValueError):
        evaluate(lab=value)


@pytest.mark.parametrize("value", [True, 1, {}, [], "invalid"])
def test_invalid_boundary_type(value):
    with pytest.raises(ValueError):
        evaluate(bounds=value)


def test_no_operational_authority():
    for name in (
        "execute", "start", "stop", "restart", "kill",
        "create_namespace", "modify_network", "authorize",
    ):
        assert not hasattr(SensorLifecycleEvaluator, name)
