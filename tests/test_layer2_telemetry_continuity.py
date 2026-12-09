"""Offline telemetry continuity and anomaly regression."""

import json

from dataclasses import FrozenInstanceError, replace
from datetime import timedelta
from itertools import product

import pytest

from backend.app.core.layer2_zones import Formation

from backend.app.core.layer2_membership import (
    MembershipVerificationState as Verification,
)

from backend.app.core.layer2_telemetry import (
    TelemetrySourceKind as SourceKind,
    TelemetrySeverity as Severity,
)

from backend.app.core.layer2_telemetry_continuity import (
    TelemetryContinuityState as State,
    TelemetryAnomalyKind as Kind,
    assess_telemetry_continuity,
)

from test_layer2_telemetry import NOW

from test_layer2_telemetry_ingestion import encoded

from test_layer2_telemetry_inventory import pair, inventory


EARLIER = NOW-timedelta(seconds=1)


def build(
    indices,
    *,
    collected_at=NOW,
    revision=2,
    formation=Formation.PRIMARY,
    role="ACTIVE",
    zone=1,
    kind=SourceKind.SYNTHETIC_FIXTURE,
    verification=Verification.VERIFIED,
):
    pairs = []

    for index in indices:
        observation, reference = pair(
            index,
            formation=formation,
            role=role,
            zone=zone,
            kind=kind,
            verification=verification,
        )

        data = json.loads(observation.payload)

        data["observed_at"] = EARLIER.isoformat()
        data["received_at"] = EARLIER.isoformat()

        observation = replace(
            observation,
            payload=encoded(data),
            topology=replace(
                observation.topology,
                observed_at=EARLIER,
            ),
            membership=replace(
                observation.membership,
                observed_at=EARLIER,
            ),
        )

        pairs.append((observation, reference))

    snapshot, reference = inventory()

    return (
        replace(
            snapshot,
            inventory_revision=revision,
            collected_at=collected_at,
            observations=tuple(item[0] for item in pairs),
        ),
        replace(
            reference,
            inventory_revision=revision,
            references=tuple(item[1] for item in pairs),
        ),
    )


def assess(previous=None, current=None, **changes):
    if previous is None:
        previous = build((1, 2), collected_at=EARLIER)

    if current is None:
        current = build((2, 3), revision=3)

    options = {
        "previous_reference": previous[1],
        "current_reference": current[1],
        "evaluated_at": NOW,
        "maximum_age": timedelta(seconds=60),
    }

    options.update(changes)

    return assess_telemetry_continuity(
        previous[0],
        current[0],
        **options,
    )


def denied(result):
    for field in (
        "execution_authorized",
        "communication_authorized",
        "collection_authorized",
        "persistence_authorized",
        "source_authenticated",
        "live_telemetry_verified",
        "live_inventory_verified",
        "durable_replay_protection_established",
        "threat_confirmed",
        "automatic_recovery_authorized",
        "automatic_failover_authorized",
    ):
        assert getattr(result, field) is False

    for anomaly in result.anomalies:
        assert anomaly.threat_confirmed is False
        assert anomaly.execution_authorized is False


def kinds(result):
    return {item.kind for item in result.anomalies}


def modify(bundle, field, value, reference_field=None):
    snapshot, expected = bundle

    item = snapshot.observations[0]
    ref = expected.references[0]

    data = json.loads(item.payload)
    data[field] = value

    item = replace(item, payload=encoded(data))

    if reference_field is not None:
        ref = replace(
            ref,
            telemetry_reference=replace(
                ref.telemetry_reference,
                **{reference_field: value},
            ),
        )

    return (
        replace(snapshot, observations=(item,)),
        replace(expected, references=(ref,)),
    )


def test_normal_progression():
    result = assess()

    assert result.state is State.ADVANCED_REFERENCE
    assert result.new_event_ids == ("event-3",)
    assert result.repeated_event_ids == ("event-2",)
    assert result.absent_event_ids == ("event-1",)
    assert result.anomalies == ()

    denied(result)


@pytest.mark.parametrize("count", (1, 2, 4, 12, 24, 48))
def test_unchanged_reference(count):
    previous = build(tuple(range(1, count+1)))

    result = assess(previous, previous)

    assert result.state is State.UNCHANGED_REFERENCE
    assert len(result.repeated_event_ids) == count
    assert result.new_event_ids == ()
    assert result.anomalies == ()

    denied(result)


@pytest.mark.parametrize("formation", tuple(Formation))
@pytest.mark.parametrize("role", ("ACTIVE", "STANDBY"))
@pytest.mark.parametrize("zone", tuple(range(1, 7)))
@pytest.mark.parametrize("kind", tuple(SourceKind))
def test_formation_continuity(formation, role, zone, kind):
    options = {
        "formation": formation,
        "role": role,
        "zone": zone,
        "kind": kind,
    }

    previous = build(
        (1, 2),
        collected_at=EARLIER,
        **options,
    )

    current = build((2, 3), revision=3, **options)

    result = assess(previous, current)

    assert result.state is State.ADVANCED_REFERENCE
    assert result.repeated_event_ids == ("event-2",)

    denied(result)


@pytest.mark.parametrize(
    "prior,current",
    tuple(product(Verification, repeat=2)),
)
def test_independent_inventory_precedence(prior, current):
    previous = build(
        (1, 2),
        collected_at=EARLIER,
        verification=prior,
    )

    present = build(
        (2, 3),
        revision=3,
        verification=current,
    )

    result = assess(previous, present)
    supplied = (prior, current)

    if Verification.REJECTED in supplied:
        expected = State.REJECTED
    elif Verification.CONFLICTING in supplied:
        expected = State.CONFLICTING
    elif Verification.STALE in supplied:
        expected = State.STALE
    elif any(
        state is not Verification.VERIFIED
        for state in supplied
    ):
        expected = State.INSUFFICIENT_EVIDENCE
    else:
        expected = State.ADVANCED_REFERENCE

    assert result.state is expected

    denied(result)


@pytest.mark.parametrize("prior", (1, 2, 10, 100, 1000))
@pytest.mark.parametrize("gap", (1, 2, 10, 100))
def test_sequence_gap(prior, gap):
    previous = build(
        (prior,),
        collected_at=EARLIER,
    )

    current = build(
        (prior+gap+1,),
        revision=3,
    )

    result = assess(previous, current)

    assert result.state is State.ANOMALY_DETECTED
    assert kinds(result) == {Kind.SEQUENCE_GAP}

    anomaly = result.anomalies[0]

    assert anomaly.previous_sequence == prior
    assert anomaly.current_sequence == prior+gap+1

    denied(result)


@pytest.mark.parametrize("prior", (2, 10, 100, 1000))
def test_sequence_regression(prior):
    previous = build(
        (prior,),
        collected_at=EARLIER,
    )

    current = build((prior-1,), revision=3)

    result = assess(previous, current)

    assert result.state is State.CONFLICTING
    assert Kind.SEQUENCE_REGRESSION in kinds(result)

    denied(result)


@pytest.mark.parametrize("index", (1, 2, 10, 100, 1000))
def test_sequence_reuse_under_new_event_identity(index):
    previous = build(
        (index,),
        collected_at=EARLIER,
    )

    current = build((index,), revision=3)

    current = modify(
        current,
        "event_id",
        f"replacement-event-{index}",
        "event_id",
    )

    result = assess(previous, current)

    assert result.state is State.CONFLICTING
    assert Kind.SEQUENCE_REUSE in kinds(result)

    denied(result)


@pytest.mark.parametrize("index", (1, 2, 10, 100))
@pytest.mark.parametrize("change", (
    "sequence",
    "evidence_reference",
    "severity",
))
def test_event_identity_reuse_conflict(index, change):
    previous = build(
        (index,),
        collected_at=EARLIER,
    )

    current = build((index,), revision=3)

    if change == "sequence":
        current = modify(
            current,
            "sequence",
            index+1,
            "expected_sequence",
        )

    elif change == "evidence_reference":
        current = modify(
            current,
            "evidence_reference",
            "replacement-evidence",
            "expected_evidence_reference",
        )

    else:
        snapshot, expected = current
        item = snapshot.observations[0]
        ref = expected.references[0]

        data = json.loads(item.payload)

        severity = next(
            candidate for candidate in Severity
            if candidate.value != data["severity"]
        )

        data["severity"] = severity.value

        item = replace(item, payload=encoded(data))

        ref = replace(
            ref,
            telemetry_reference=replace(
                ref.telemetry_reference,
                severity=severity,
            ),
        )

        current = (
            replace(snapshot, observations=(item,)),
            replace(expected, references=(ref,)),
        )

    result = assess(previous, current)

    assert result.state is State.CONFLICTING
    assert Kind.EVENT_IDENTITY_CONFLICT in kinds(result)

    denied(result)


def test_repeated_event_with_refreshed_receipt_time():
    previous = build((1,), collected_at=EARLIER)
    current = build((1,), revision=3)

    current = modify(
        current,
        "received_at",
        NOW.isoformat(),
    )

    result = assess(previous, current)

    assert result.state is State.ADVANCED_REFERENCE
    assert result.repeated_event_ids == ("event-1",)
    assert result.anomalies == ()

    denied(result)


@pytest.mark.parametrize("old_revision", (2, 3, 10))
def test_inventory_revision_regression(old_revision):
    previous = build(
        (1,),
        revision=old_revision,
        collected_at=EARLIER,
    )

    current = build(
        (1,),
        revision=old_revision-1,
    )

    result = assess(previous, current)

    assert result.state is State.CONFLICTING
    assert "INVENTORY_REVISION_REGRESSION" in result.reason_codes

    denied(result)


@pytest.mark.parametrize("indices", (
    (1, 2, 3),
    (2, 3),
    (3,),
    (1,),
))
def test_material_change_without_revision_advance(indices):
    previous = build(
        (1, 2),
        collected_at=EARLIER,
    )

    current = build(indices, revision=2)

    result = assess(previous, current)

    assert result.state is State.CONFLICTING
    assert (
        "MATERIAL_CHANGE_WITHOUT_REVISION_ADVANCE"
        in result.reason_codes
    )

    denied(result)


def test_revision_without_collection_advance():
    previous = build((1,), revision=2)
    current = build((1,), revision=3)

    result = assess(previous, current)

    assert result.state is State.CONFLICTING
    assert (
        "REVISION_ADVANCED_WITHOUT_COLLECTION_ADVANCE"
        in result.reason_codes
    )

    denied(result)


def test_collection_time_regression():
    previous = build((1,), revision=2)

    current = build(
        (1,),
        revision=3,
        collected_at=EARLIER,
    )

    result = assess(previous, current)

    assert result.state is State.CONFLICTING
    assert (
        "INVENTORY_COLLECTION_TIME_REGRESSION"
        in result.reason_codes
    )

    denied(result)


def test_inventory_identity_changed():
    previous = build((1,), collected_at=EARLIER)
    snapshot, reference = build((1,), revision=3)

    current = (
        replace(snapshot, inventory_id="different-inventory"),
        replace(reference, inventory_id="different-inventory"),
    )

    result = assess(previous, current)

    assert result.state is State.CONFLICTING
    assert "INVENTORY_IDENTITY_CHANGED" in result.reason_codes

    denied(result)


@pytest.mark.parametrize("formation", tuple(Formation))
@pytest.mark.parametrize("zone", tuple(range(1, 7)))
def test_previously_observed_stream_absent(formation, zone):
    other = next(
        item for item in Formation
        if item is not formation
    )

    previous = build(
        (1,),
        collected_at=EARLIER,
        formation=formation,
        zone=zone,
    )

    current = build(
        (2,),
        revision=3,
        formation=other,
        zone=zone,
    )

    result = assess(previous, current)

    assert result.state is State.ANOMALY_DETECTED
    assert Kind.STREAM_NOT_OBSERVED in kinds(result)

    denied(result)


@pytest.mark.parametrize("side", ("previous", "current", "both"))
def test_empty_inventory_evidence(side):
    previous = build(
        () if side in {"previous", "both"} else (1,),
        collected_at=EARLIER,
    )

    current = build(
        () if side in {"current", "both"} else (2,),
        revision=3,
    )

    result = assess(previous, current)

    assert result.state is State.INSUFFICIENT_EVIDENCE

    denied(result)


@pytest.mark.parametrize("side", ("previous", "current"))
@pytest.mark.parametrize("raw", (
    b"",
    b"{",
    b"[]",
    b"\xff",
    b'{"x":1,"x":2}',
    b"["*33+b"]"*33,
))
def test_invalid_inventory_evidence(side, raw):
    previous = build((1,), collected_at=EARLIER)
    current = build((2,), revision=3)

    bundle = previous if side == "previous" else current

    snapshot, reference = bundle

    replacement = (
        replace(
            snapshot,
            observations=(
                replace(snapshot.observations[0], payload=raw),
            ),
        ),
        reference,
    )

    result = assess(
        replacement if side == "previous" else previous,
        replacement if side == "current" else current,
    )

    assert result.state is State.REJECTED
    assert result.anomalies == ()

    denied(result)


@pytest.mark.parametrize("side", ("previous", "current"))
def test_duplicate_inventory_identity_blocks_continuity(side):
    previous = build((1,), collected_at=EARLIER)
    current = build((2,), revision=3)

    snapshot, reference = (
        previous if side == "previous" else current
    )

    replacement = (
        replace(
            snapshot,
            observations=snapshot.observations*2,
        ),
        reference,
    )

    result = assess(
        replacement if side == "previous" else previous,
        replacement if side == "current" else current,
    )

    assert result.state is State.CONFLICTING

    denied(result)


@pytest.mark.parametrize("side", (
    "previous_reference",
    "current_reference",
))
@pytest.mark.parametrize("invalid", (None, True, 1, [], {}, "invalid"))
def test_invalid_reference_contract(side, invalid):
    with pytest.raises(TypeError):
        assess(**{side: invalid})


@pytest.mark.parametrize("invalid", (
    None, True, 1, "timestamp", NOW.replace(tzinfo=None),
))
def test_invalid_evaluation_timestamp(invalid):
    with pytest.raises((TypeError, ValueError)):
        assess(evaluated_at=invalid)


@pytest.mark.parametrize("invalid", (
    None,
    True,
    "60",
    timedelta(0),
    timedelta(seconds=-1),
    timedelta(days=2),
))
def test_invalid_maximum_age(invalid):
    with pytest.raises((TypeError, ValueError)):
        assess(maximum_age=invalid)


def test_stale_history_not_treated_as_current_continuity():
    result = assess(
        evaluated_at=NOW+timedelta(seconds=61),
    )

    assert result.state is State.STALE
    assert result.new_event_ids == ()

    denied(result)


def test_result_order_independence():
    previous = build((1, 2, 3), collected_at=EARLIER)
    current = build((2, 3, 4), revision=3)

    first = assess(previous, current)

    def reverse(bundle):
        snapshot, reference = bundle

        return (
            replace(
                snapshot,
                observations=tuple(reversed(snapshot.observations)),
            ),
            replace(
                reference,
                references=tuple(reversed(reference.references)),
            ),
        )

    second = assess(reverse(previous), reverse(current))

    assert first == second

    denied(first)


def test_result_immutable():
    result = assess()

    with pytest.raises(FrozenInstanceError):
        result.state = State.REJECTED


def test_anomaly_immutable():
    result = assess(
        build((1,), collected_at=EARLIER),
        build((3,), revision=3),
    )

    with pytest.raises(FrozenInstanceError):
        result.anomalies[0].kind = Kind.SEQUENCE_REUSE

    denied(result)


def test_default_deny_reference_preserved():
    from backend.app.core.layer2_zones import (
        DEFAULT_DENY_MATRIX,
        ReferenceDecision,
    )

    result = assess()

    assert result.state is State.ADVANCED_REFERENCE
    assert len(DEFAULT_DENY_MATRIX) == 144

    for entry in DEFAULT_DENY_MATRIX.values():
        assert getattr(entry, "decision", entry) is (
            ReferenceDecision.DENY
        )

    denied(result)


def test_source_revision_regression():
    snapshot, expected = build(
        (1,),
        collected_at=EARLIER,
    )

    item = snapshot.observations[0]
    ref = expected.references[0]
    data = json.loads(item.payload)

    data["source_revision"] = 3

    item = replace(item, payload=encoded(data))

    ref = replace(
        ref,
        telemetry_reference=replace(
            ref.telemetry_reference,
            expected_source_revision=3,
        ),
    )

    previous = (
        replace(snapshot, observations=(item,)),
        replace(expected, references=(ref,)),
    )

    result = assess(
        previous,
        build((2,), revision=3),
    )

    assert result.state is State.CONFLICTING
    assert Kind.SOURCE_REVISION_REGRESSION in kinds(result)

    denied(result)


def test_same_event_resource_reassignment():
    previous = build((1,), collected_at=EARLIER)

    snapshot, expected = build((1,), revision=3)

    item = snapshot.observations[0]
    ref = expected.references[0]

    topology = replace(
        item.topology,
        resource_id="different-resource",
    )

    membership = replace(
        item.membership,
        resource_id="different-resource",
    )

    item = replace(
        item,
        topology=topology,
        membership=membership,
    )

    ref = replace(ref, expected_topology=topology)

    current = (
        replace(snapshot, observations=(item,)),
        replace(expected, references=(ref,)),
    )

    result = assess(previous, current)

    assert result.state is State.CONFLICTING
    assert Kind.RESOURCE_BINDING_CONFLICT in kinds(result)

    denied(result)


def test_event_time_regression():
    previous = build((1,), collected_at=EARLIER)

    snapshot, expected = build((2,), revision=3)

    item = snapshot.observations[0]
    timestamp = EARLIER-timedelta(seconds=1)

    data = json.loads(item.payload)
    data["observed_at"] = timestamp.isoformat()
    data["received_at"] = timestamp.isoformat()

    item = replace(
        item,
        payload=encoded(data),
        topology=replace(
            item.topology,
            observed_at=timestamp,
        ),
        membership=replace(
            item.membership,
            observed_at=timestamp,
        ),
    )

    current = (
        replace(snapshot, observations=(item,)),
        expected,
    )

    result = assess(previous, current)

    assert result.state is State.ANOMALY_DETECTED
    assert Kind.EVENT_TIME_REGRESSION in kinds(result)

    denied(result)
