"""Permanent regression tests for Suricata boundary contracts."""

from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone

import pytest

from backend.app.core.suricata_execution_boundary import (
    BoundaryState,
    REQUIRED_CHECKS,
    SensorConfigurationReference,
    SensorBoundaryEvidence,
    SensorExecutionBoundary,
)

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
LIMIT = timedelta(seconds=60)

BOOT = "f9bd2873-1ded-4b5b-82cc-71390f19ad11"
OTHER_BOOT = "a9bd2873-1ded-4b5b-82cc-71390f19ad11"


def reference(**changes):
    values = {
        "component_id": "L1-PRIMARY-ACTIVE",
        "reference_id": "laboratory-reference",
        "executable_path": "/usr/bin/suricata",
        "executable_digest": "a" * 64,
        "configuration_path": "/laboratory/suricata.yaml",
        "configuration_digest": "b" * 64,
        "namespace": "vyurax-test",
        "interface": "vyr-test",
        "boot_id": BOOT,
    }

    values.update(changes)
    return SensorConfigurationReference(**values)


def evidence(**changes):
    ref = reference()

    values = {
        "reference_fingerprint": ref.fingerprint,
        "component_id": ref.component_id,
        "observer_id": "laboratory-observer",
        "observed_at": NOW,
        "boot_id": ref.boot_id,
        "executable_digest": ref.executable_digest,
        "configuration_digest": ref.configuration_digest,
        "namespace": ref.namespace,
        "interface": ref.interface,
        **{name: True for name in REQUIRED_CHECKS},
    }

    values.update(changes)
    return SensorBoundaryEvidence(**values)


def evaluate(item=None, ref=None, **changes):
    values = {
        "evaluated_at": NOW,
        "max_age": LIMIT,
    }

    values.update(changes)

    return SensorExecutionBoundary.evaluate(
        reference() if ref is None else ref,
        evidence() if item is None else item,
        **values,
    )


def test_consistent_evidence_never_authorizes_execution():
    result = evaluate()

    assert result.state is BoundaryState.EVIDENCE_CONSISTENT
    assert result.reasons == ()
    assert result.execution_authorized is False


@pytest.mark.parametrize("name", REQUIRED_CHECKS)
def test_failed_measurement_blocks(name):
    result = evaluate(evidence(**{name: False}))

    assert result.state is BoundaryState.BLOCKED
    assert result.execution_authorized is False


@pytest.mark.parametrize("name", REQUIRED_CHECKS)
def test_unknown_measurement_is_indeterminate(name):
    result = evaluate(evidence(**{name: None}))

    assert result.state is BoundaryState.INDETERMINATE
    assert result.execution_authorized is False


@pytest.mark.parametrize(
    "field,value",
    [
        ("reference_fingerprint", "c" * 64),
        ("component_id", "L1-SECONDARY-ACTIVE"),
        ("boot_id", OTHER_BOOT),
        ("executable_digest", "c" * 64),
        ("configuration_digest", "c" * 64),
        ("namespace", "other-laboratory"),
        ("interface", "other-veth"),
    ],
)
def test_identity_mismatch_blocks(field, value):
    result = evaluate(evidence(**{field: value}))

    assert result.state is BoundaryState.BLOCKED
    assert result.execution_authorized is False


@pytest.mark.parametrize(
    "field",
    [
        "executable_digest",
        "configuration_digest",
        "namespace",
        "interface",
    ],
)
def test_missing_identity(field):
    result = evaluate(evidence(**{field: None}))

    assert result.state is BoundaryState.INDETERMINATE


@pytest.mark.parametrize(
    "age,expected",
    [
        (-1, BoundaryState.BLOCKED),
        (0, BoundaryState.EVIDENCE_CONSISTENT),
        (59, BoundaryState.EVIDENCE_CONSISTENT),
        (60, BoundaryState.EVIDENCE_CONSISTENT),
        (61, BoundaryState.BLOCKED),
    ],
)
def test_freshness_boundary(age, expected):
    result = evaluate(
        evidence(observed_at=NOW - timedelta(seconds=age))
    )

    assert result.state is expected
    assert result.execution_authorized is False


def test_known_failure_not_hidden_by_unknown_evidence():
    result = evaluate(evidence(
        laboratory_isolation_verified=False,
        namespace=None,
        reference_authenticated=None,
    ))

    assert result.state is BoundaryState.BLOCKED
    assert "LABORATORY_ISOLATION_VERIFIED_FAILED" in result.reasons
    assert "NAMESPACE_MISSING" in result.reasons


@pytest.mark.parametrize(
    "field",
    ["component_id", "reference_id"],
)
@pytest.mark.parametrize(
    "value",
    [None, "", " ", " bad", True, 1, "x" * 257],
)
def test_invalid_reference_identity(field, value):
    with pytest.raises(ValueError):
        reference(**{field: value})


@pytest.mark.parametrize(
    "field",
    ["executable_digest", "configuration_digest"],
)
@pytest.mark.parametrize(
    "value",
    [None, True, "", "a" * 63, "a" * 65, "A" * 64, "g" * 64],
)
def test_invalid_reference_digest(field, value):
    with pytest.raises(ValueError):
        reference(**{field: value})


@pytest.mark.parametrize(
    "field",
    ["executable_path", "configuration_path"],
)
@pytest.mark.parametrize(
    "value",
    [
        None,
        "relative",
        "/tmp/../file",
        "/tmp//file",
        "/",
        "//tmp/file",
        "/tmp/file\n",
    ],
)
def test_invalid_reference_path(field, value):
    with pytest.raises(ValueError):
        reference(**{field: value})


def test_reference_paths_must_differ():
    with pytest.raises(ValueError):
        reference(configuration_path="/usr/bin/suricata")


@pytest.mark.parametrize(
    "field",
    ["namespace", "interface"],
)
@pytest.mark.parametrize(
    "value",
    [None, "", "lo", "eth0", "default", "bad/name", "bad name"],
)
def test_invalid_network_reference(field, value):
    with pytest.raises(ValueError):
        reference(**{field: value})


def test_interface_length_limit():
    with pytest.raises(ValueError):
        reference(interface="a" * 16)


def test_namespace_length_limit():
    with pytest.raises(ValueError):
        reference(namespace="a" * 129)


@pytest.mark.parametrize(
    "value",
    [
        None,
        True,
        "",
        "invalid",
        BOOT.upper(),
        "00000000-0000-0000-0000-000000000000",
    ],
)
def test_invalid_boot_identity(value):
    with pytest.raises(ValueError):
        reference(boot_id=value)


@pytest.mark.parametrize("name", REQUIRED_CHECKS)
@pytest.mark.parametrize("value", [0, 1, "true", [], {}])
def test_invalid_boundary_measurements(name, value):
    with pytest.raises(ValueError):
        evidence(**{name: value})


@pytest.mark.parametrize(
    "value",
    [None, True, "now", datetime(2026, 1, 1)],
)
def test_invalid_observation_timestamp(value):
    with pytest.raises(ValueError):
        evidence(observed_at=value)


@pytest.mark.parametrize(
    "value",
    [None, True, "now", datetime(2026, 1, 1)],
)
def test_invalid_evaluation_timestamp(value):
    with pytest.raises(ValueError):
        evaluate(evaluated_at=value)


@pytest.mark.parametrize(
    "value",
    [None, True, 60, timedelta(0), timedelta(seconds=-1)],
)
def test_invalid_freshness_threshold(value):
    with pytest.raises(ValueError):
        evaluate(max_age=value)


@pytest.mark.parametrize(
    "field,value",
    [
        ("component_id", "L1-SECONDARY-ACTIVE"),
        ("reference_id", "another-reference"),
        ("executable_path", "/another/executable"),
        ("executable_digest", "c" * 64),
        ("configuration_path", "/another/configuration"),
        ("configuration_digest", "c" * 64),
        ("namespace", "another-namespace"),
        ("interface", "another-veth"),
        ("boot_id", OTHER_BOOT),
    ],
)
def test_reference_fingerprint_binds_fields(field, value):
    assert reference().fingerprint != reference(
        **{field: value}
    ).fingerprint


def test_deterministic_fingerprint():
    assert reference().fingerprint == reference().fingerprint


def test_detached_reference_payload():
    item = reference()
    before = item.fingerprint

    payload = item.payload()
    payload["namespace"] = "changed"

    assert item.fingerprint == before


def test_immutable_reference():
    item = reference()

    with pytest.raises(FrozenInstanceError):
        item.namespace = "changed"


def test_immutable_evidence():
    item = evidence()

    with pytest.raises(FrozenInstanceError):
        item.interface = "changed"


def test_immutable_assessment():
    item = evaluate()

    with pytest.raises(FrozenInstanceError):
        item.state = BoundaryState.BLOCKED


def test_timezone_normalization():
    offset = timezone(timedelta(hours=5, minutes=30))

    result = evaluate(
        evidence(observed_at=NOW.astimezone(offset)),
        evaluated_at=NOW.astimezone(offset),
    )

    assert result.evaluated_at == NOW
    assert result.evaluated_at.tzinfo is timezone.utc


def test_reference_replacement_invalidates_old_evidence():
    changed = replace(
        reference(),
        configuration_digest="d" * 64,
    )

    assert evaluate(
        ref=changed
    ).state is BoundaryState.BLOCKED


@pytest.mark.parametrize(
    "value", [True, 1, {}, [], "invalid"]
)
def test_invalid_reference_type(value):
    with pytest.raises(ValueError):
        evaluate(ref=value)


@pytest.mark.parametrize(
    "value", [True, 1, {}, [], "invalid"]
)
def test_invalid_evidence_type(value):
    with pytest.raises(ValueError):
        evaluate(item=value)


def test_no_operational_execution_methods():
    for name in (
        "execute",
        "start",
        "stop",
        "restart",
        "authorize",
        "modify_network",
    ):
        assert not hasattr(SensorExecutionBoundary, name)
