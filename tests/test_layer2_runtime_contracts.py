"""Layer 2 read-only runtime monitoring contract regression."""

import json

from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from backend.app.core.layer2_runtime_contracts import (
    MonitoringCapability as Capability,
    ObservationKind as Kind,
    ReportedState as Reported,
    MonitoringState as State,
    MonitoringObservation,
    assess_layer2_monitoring,
    monitoring_payload,
)


NOW = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)
AGE = timedelta(seconds=60)

CAPABILITIES = tuple(Capability)

AUTHORITY_FIELDS = (
    "operational_execution_authorized",
    "operational_evidence_authenticated",
    "operational_readiness_verified",
    "live_segmentation_verified",
    "live_runtime_verified",
    "automatic_failover_authorized",
    "automatic_rotation_authorized",
    "automatic_remediation_authorized",
    "firewall_mutation_authorized",
    "quarantine_release_authorized",
    "trust_restoration_authorized",
    "production_readiness_established",
)


def observation(
    capability,
    kind=Kind.OFFLINE_REFERENCE,
    state=Reported.AVAILABLE,
):
    return MonitoringObservation(
        capability=capability,
        kind=kind,
        reported_state=state,
        observer_id="monitoring-reference-observer",
        observed_at=NOW-timedelta(seconds=1),
        evidence_sha256="a"*64,
    )


def assess(actual, expected=None, **updates):
    inputs = {
        "expected_observations":
            actual if expected is None else expected,
        "evaluated_at": NOW,
        "maximum_age": AGE,
    }

    inputs.update(updates)

    return assess_layer2_monitoring(actual, **inputs)


def find(result, capability):
    return next(
        item for item in result.capabilities
        if item.capability is capability
    )


def denied(result):
    assert result.read_only is True
    assert result.human_review_required is True
    assert result.reference_decision == "DENY"

    for name in AUTHORITY_FIELDS:
        assert getattr(result, name) is False


@pytest.mark.parametrize("capability", CAPABILITIES)
@pytest.mark.parametrize("kind", tuple(Kind))
def test_available_observation(capability, kind):
    item = observation(capability, kind)
    result = assess((item,))
    selected = find(result, capability)

    assert selected.state is (
        State.REFERENCE_REVIEWABLE
        if kind is Kind.OFFLINE_REFERENCE
        else State.RUNTIME_REPORTED
    )

    assert selected.observation == item
    assert result.verified_live_capabilities == 0

    denied(result)
    denied(selected)
    denied(item)


@pytest.mark.parametrize("capability", CAPABILITIES)
@pytest.mark.parametrize("reported,expected", (
    (Reported.UNKNOWN, State.INDETERMINATE),
    (Reported.DEGRADED, State.INDETERMINATE),
    (Reported.UNAVAILABLE, State.UNAVAILABLE),
))
def test_nonhealthy_report(capability, reported, expected):
    item = observation(capability, state=reported)
    result = assess((item,))

    assert find(result, capability).state is expected
    denied(result)


@pytest.mark.parametrize("capability", CAPABILITIES)
@pytest.mark.parametrize("side", ("supplied", "expected"))
def test_missing_reference(capability, side):
    item = observation(capability)

    result = assess(
        () if side == "supplied" else (item,),
        (item,) if side == "supplied" else (),
    )

    assert find(result, capability).state is State.MISSING
    denied(result)


@pytest.mark.parametrize("capability", CAPABILITIES)
@pytest.mark.parametrize("side", ("supplied", "expected"))
def test_duplicate_reference(capability, side):
    item = observation(capability)

    result = assess(
        (item, item) if side == "supplied" else (item,),
        (item, item) if side == "expected" else (item,),
    )

    assert find(result, capability).state is State.CONFLICTING


@pytest.mark.parametrize("capability", CAPABILITIES)
@pytest.mark.parametrize("seconds", (60, 61, 300))
def test_stale_reference(capability, seconds):
    item = replace(
        observation(capability),
        observed_at=NOW-timedelta(seconds=seconds),
    )

    assert (
        find(assess((item,)), capability).state
        is State.STALE
    )


@pytest.mark.parametrize("capability", CAPABILITIES)
def test_future_reference(capability):
    item = replace(
        observation(capability),
        observed_at=NOW+timedelta(microseconds=1),
    )

    assert (
        find(assess((item,)), capability).state
        is State.REJECTED
    )


@pytest.mark.parametrize("capability", CAPABILITIES)
@pytest.mark.parametrize("field,value", (
    ("evidence_sha256", "b"*64),
    ("observer_id", "different-observer"),
    ("kind", Kind.RUNTIME_REPORT),
    ("reported_state", Reported.UNAVAILABLE),
))
def test_reference_conflict(capability, field, value):
    item = observation(capability)
    expected = replace(item, **{field: value})

    result = assess((item,), (expected,))

    assert find(result, capability).state is State.CONFLICTING


@pytest.mark.parametrize("invalid", (
    "", "A"*64, "g"*64, "a"*63, None, True,
))
def test_invalid_fingerprint(invalid):
    with pytest.raises(ValueError):
        replace(
            observation(Capability.ACRR),
            evidence_sha256=invalid,
        )


@pytest.mark.parametrize("invalid", (
    "", "contains space", "\n", None, True, "x"*257,
))
def test_invalid_observer(invalid):
    with pytest.raises(ValueError):
        replace(
            observation(Capability.ACRR),
            observer_id=invalid,
        )


@pytest.mark.parametrize("invalid", (
    None, True, 60, timedelta(0),
    timedelta(seconds=-1),
    timedelta(seconds=301),
))
def test_invalid_freshness_threshold(invalid):
    with pytest.raises(ValueError):
        assess((), maximum_age=invalid)


@pytest.mark.parametrize("field,value", (
    ("capability", "ACRR"),
    ("kind", "OFFLINE_REFERENCE"),
    ("reported_state", "AVAILABLE"),
))
def test_exact_enum_type(field, value):
    with pytest.raises(TypeError):
        replace(
            observation(Capability.ACRR),
            **{field: value},
        )


def test_naive_timestamp_rejected():
    with pytest.raises(ValueError):
        replace(
            observation(Capability.ACRR),
            observed_at=NOW.replace(tzinfo=None),
        )


def test_empty_inventory_is_not_ready():
    result = assess(())

    assert result.complete_inventory
    assert len(result.capabilities) == 9

    assert all(
        item.state is State.MISSING
        for item in result.capabilities
    )

    assert result.reference_reviewable_count == 0
    assert result.runtime_reported_count == 0
    assert result.verified_live_capabilities == 0

    denied(result)


@pytest.mark.parametrize("kind", tuple(Kind))
def test_complete_inventory(kind):
    items = tuple(
        observation(capability, kind)
        for capability in CAPABILITIES
    )

    result = assess(items)

    assert result.complete_inventory
    assert result.total_capabilities == 9
    assert result.verified_live_capabilities == 0

    assert result.reference_reviewable_count == (
        9 if kind is Kind.OFFLINE_REFERENCE else 0
    )

    assert result.runtime_reported_count == (
        9 if kind is Kind.RUNTIME_REPORT else 0
    )

    denied(result)


def test_deterministic_inventory_order():
    items = tuple(
        observation(capability)
        for capability in CAPABILITIES
    )

    assert assess(items) == assess(tuple(reversed(items)))


def test_json_payload():
    result = assess(tuple(
        observation(capability)
        for capability in CAPABILITIES
    ))

    payload = monitoring_payload(result)

    assert json.loads(json.dumps(payload)) == payload
    assert payload["layer_id"] == 2
    assert payload["schema_version"] == 1
    assert payload["snapshot_atomic"] is False
    assert payload["read_only"] is True
    assert payload["reference_decision"] == "DENY"
    assert payload["verified_live_capabilities"] == 0
    assert payload["operational_execution_authorized"] is False
    assert payload["production_readiness_established"] is False
    assert len(payload["capabilities"]) == 9

    for item in payload["capabilities"]:
        assert item["operational_execution_authorized"] is False
        assert item["operational_evidence_authenticated"] is False

        assert "observer_id" not in item
        assert "evidence_sha256" not in item


@pytest.mark.parametrize("field", AUTHORITY_FIELDS)
@pytest.mark.parametrize("kind", ("observation", "assessment", "item"))
def test_authority_immutable(field, kind):
    item = observation(Capability.ACRR)
    result = assess((item,))

    selected = {
        "observation": item,
        "assessment": result,
        "item": find(result, Capability.ACRR),
    }[kind]

    with pytest.raises((AttributeError, TypeError)):
        setattr(selected, field, True)

    assert getattr(selected, field) is False


def test_invalid_inventory_type():
    with pytest.raises(ValueError):
        assess([])


def test_invalid_inventory_member():
    with pytest.raises(TypeError):
        assess(("ACRR",))


def test_inventory_limit():
    item = observation(Capability.ACRR)

    with pytest.raises(ValueError):
        assess((item,)*65)


def test_invalid_payload_type():
    with pytest.raises(TypeError):
        monitoring_payload({})
