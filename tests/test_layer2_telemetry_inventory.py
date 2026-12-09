"""Offline telemetry inventory consistency regression."""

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
)

from backend.app.core.layer2_telemetry_inventory import (
    MAX_TELEMETRY_INVENTORY_RECORDS,
    MAX_TELEMETRY_INVENTORY_BYTES,
    TelemetryInventoryObservation,
    TelemetryInventorySnapshot,
    TelemetryInventoryReference,
    TelemetryInventoryState as State,
    assess_telemetry_inventory,
)

from test_layer2_telemetry import (
    NOW,
    reference,
)

from test_layer2_telemetry_ingestion import (
    payload,
    encoded,
)

from test_layer2_telemetry_correlation import fixture


def pair(
    index=1,
    formation=Formation.PRIMARY,
    role="ACTIVE",
    zone=1,
    kind=SourceKind.SYNTHETIC_FIXTURE,
    verification=Verification.VERIFIED,
):
    record, topology, membership, expected = fixture(
        formation=formation,
        role=role,
        zone=zone,
        kind=kind,
    )

    origin = replace(
        record.source,
        source_id=f"source-{formation.value}-{role}-{zone}-{kind.value}",
    )

    record = replace(
        record,
        source=origin,
        event_id=f"event-{index}",
        sequence=index,
        evidence_reference=f"evidence-{index}",
        verification_state=verification,
    )

    expected = replace(
        expected,
        correlation_id=f"correlation-{index}",
        telemetry_reference=reference(record),
    )

    observation = TelemetryInventoryObservation(
        correlation_id=expected.correlation_id,
        payload=encoded(payload(record)),
        topology=topology,
        membership=membership,
    )

    return observation, expected


def inventory(count=1):
    pairs = tuple(
        pair(index) for index in range(1, count+1)
    )

    snapshot = TelemetryInventorySnapshot(
        inventory_id="inventory-one",
        inventory_revision=2,
        collected_at=NOW,
        observations=tuple(item[0] for item in pairs),
    )

    expected = TelemetryInventoryReference(
        inventory_id="inventory-one",
        inventory_revision=2,
        references=tuple(item[1] for item in pairs),
    )

    return snapshot, expected


def assess(snapshot=None, expected=None, **changes):
    baseline = inventory()

    if snapshot is None:
        snapshot = baseline[0]

    if expected is None:
        expected = baseline[1]

    options = {
        "reference": expected,
        "evaluated_at": NOW,
        "maximum_age": timedelta(seconds=60),
    }

    options.update(changes)

    return assess_telemetry_inventory(snapshot, **options)


def denied(result):
    for field in (
        "execution_authorized",
        "communication_authorized",
        "collection_authorized",
        "persistence_authorized",
        "source_authenticated",
        "live_telemetry_verified",
        "live_inventory_verified",
        "live_resource_ownership_verified",
        "automatic_recovery_authorized",
        "automatic_failover_authorized",
        "threat_confirmed",
    ):
        assert getattr(result, field) is False

    assert result.inventory_consistent is (
        result.state is State.CURRENT_REFERENCE
    )


@pytest.mark.parametrize("count", (1, 2, 4, 12, 24, 48))
def test_consistent_inventory(count):
    snapshot, expected = inventory(count)

    result = assess(snapshot, expected)

    assert result.state is State.CURRENT_REFERENCE
    assert result.expected_records == count
    assert result.observed_records == count
    assert result.consistent_records == count
    assert len(result.item_assessments) == count

    denied(result)


@pytest.mark.parametrize("formation", tuple(Formation))
@pytest.mark.parametrize("role", ("ACTIVE", "STANDBY"))
@pytest.mark.parametrize("zone", tuple(range(1, 7)))
@pytest.mark.parametrize("kind", tuple(SourceKind))
def test_all_formation_component_zone_bindings(
    formation, role, zone, kind,
):
    observation, reference_record = pair(
        1, formation, role, zone, kind,
    )

    snapshot, expected = inventory()

    result = assess(
        replace(snapshot, observations=(observation,)),
        replace(expected, references=(reference_record,)),
    )

    assert result.state is State.CURRENT_REFERENCE
    assert result.consistent_records == 1

    denied(result)


def test_full_mixed_formation_inventory():
    pairs = tuple(
        pair(index, formation, role, zone, kind)
        for index, (formation, role, zone, kind) in enumerate(
            product(
                Formation,
                ("ACTIVE", "STANDBY"),
                range(1, 7),
                SourceKind,
            ),
            1,
        )
    )

    snapshot, expected = inventory()

    result = assess(
        replace(
            snapshot,
            observations=tuple(item[0] for item in pairs),
        ),
        replace(
            expected,
            references=tuple(item[1] for item in pairs),
        ),
    )

    assert result.state is State.CURRENT_REFERENCE
    assert result.consistent_records == 48

    denied(result)


@pytest.mark.parametrize(
    "first,second",
    tuple(product(Verification, repeat=2)),
)
def test_inventory_evidence_precedence(first, second):
    one = pair(1, verification=first)
    two = pair(2, verification=second)

    snapshot, expected = inventory(2)

    result = assess(
        replace(snapshot, observations=(one[0], two[0])),
        replace(expected, references=(one[1], two[1])),
    )

    states = (first, second)

    if Verification.REJECTED in states:
        required = State.REJECTED
    elif Verification.CONFLICTING in states:
        required = State.CONFLICTING
    elif Verification.STALE in states:
        required = State.STALE
    elif any(
        state is not Verification.VERIFIED
        for state in states
    ):
        required = State.INSUFFICIENT_EVIDENCE
    else:
        required = State.CURRENT_REFERENCE

    assert result.state is required

    denied(result)


@pytest.mark.parametrize(
    "first,second,third",
    tuple(product(Verification, repeat=3)),
)
def test_three_event_evidence_precedence(
    first, second, third,
):
    pairs = tuple(
        pair(index, verification=state)
        for index, state in enumerate(
            (first, second, third), 1,
        )
    )

    snapshot, expected = inventory(3)

    result = assess(
        replace(
            snapshot,
            observations=tuple(item[0] for item in pairs),
        ),
        replace(
            expected,
            references=tuple(item[1] for item in pairs),
        ),
    )

    supplied = (first, second, third)

    if Verification.REJECTED in supplied:
        required = State.REJECTED
    elif Verification.CONFLICTING in supplied:
        required = State.CONFLICTING
    elif Verification.STALE in supplied:
        required = State.STALE
    elif any(
        state is not Verification.VERIFIED
        for state in supplied
    ):
        required = State.INSUFFICIENT_EVIDENCE
    else:
        required = State.CURRENT_REFERENCE

    assert result.state is required

    denied(result)


@pytest.mark.parametrize("count", (1, 2, 5))
def test_missing_expected_events(count):
    snapshot, expected = inventory(count+1)

    result = assess(
        replace(
            snapshot,
            observations=snapshot.observations[:-1],
        ),
        expected,
    )

    assert result.state is State.INSUFFICIENT_EVIDENCE
    assert result.missing_correlations == (
        f"correlation-{count+1}",
    )

    denied(result)


@pytest.mark.parametrize("count", (1, 2, 5))
def test_unexpected_events(count):
    snapshot, expected = inventory(count+1)

    result = assess(
        snapshot,
        replace(
            expected,
            references=expected.references[:-1],
        ),
    )

    assert result.state is State.CONFLICTING
    assert result.unexpected_correlations == (
        f"correlation-{count+1}",
    )

    denied(result)


@pytest.mark.parametrize("side", (
    "observed", "expected", "both",
))
def test_duplicate_correlation_ids(side):
    snapshot, expected = inventory()

    if side in {"observed", "both"}:
        snapshot = replace(
            snapshot,
            observations=snapshot.observations*2,
        )

    if side in {"expected", "both"}:
        expected = replace(
            expected,
            references=expected.references*2,
        )

    result = assess(snapshot, expected)

    assert result.state is State.CONFLICTING
    assert result.duplicate_correlations == ("correlation-1",)
    assert result.item_assessments == ()
    assert result.consistent_records == 0

    denied(result)


@pytest.mark.parametrize("side", (
    "observed", "expected", "both",
))
def test_empty_inventory(side):
    snapshot, expected = inventory()

    if side in {"observed", "both"}:
        snapshot = replace(snapshot, observations=())

    if side in {"expected", "both"}:
        expected = replace(expected, references=())

    result = assess(snapshot, expected)

    required = (
        State.CONFLICTING
        if side == "expected"
        else State.INSUFFICIENT_EVIDENCE
    )

    assert result.state is required

    denied(result)


@pytest.mark.parametrize("field,reason", (
    ("event_id", "DUPLICATE_EXPECTED_EVENT_ID"),
    (
        "expected_sequence",
        "DUPLICATE_EXPECTED_STREAM_SEQUENCE",
    ),
))
def test_duplicate_expected_event_identity(field, reason):
    snapshot, expected = inventory(2)
    one, two = expected.references

    second = replace(
        two.telemetry_reference,
        **{
            field: getattr(one.telemetry_reference, field)
        },
    )

    result = assess(
        snapshot,
        replace(
            expected,
            references=(
                one,
                replace(two, telemetry_reference=second),
            ),
        ),
    )

    assert result.state is State.CONFLICTING
    assert reason in result.reason_codes

    denied(result)


@pytest.mark.parametrize("field,reason", (
    ("event_id", "DUPLICATE_OBSERVED_EVENT_ID"),
    ("sequence", "DUPLICATE_OBSERVED_STREAM_SEQUENCE"),
))
def test_duplicate_observed_event_identity(field, reason):
    import json

    snapshot, expected = inventory(2)
    one, two = snapshot.observations

    first_data = json.loads(one.payload)
    second_data = json.loads(two.payload)

    second_data[field] = first_data[field]

    result = assess(
        replace(
            snapshot,
            observations=(
                one,
                replace(two, payload=encoded(second_data)),
            ),
        ),
        expected,
    )

    assert result.state is State.CONFLICTING
    assert reason in result.reason_codes

    denied(result)


def test_conflicting_source_binding():
    first = pair(1, formation=Formation.PRIMARY)
    second = pair(2, formation=Formation.SECONDARY)

    source = replace(
        second[1].telemetry_reference.source,
        source_id=first[1].telemetry_reference.source.source_id,
    )

    second_reference = replace(
        second[1],
        telemetry_reference=replace(
            second[1].telemetry_reference,
            source=source,
        ),
    )

    snapshot, expected = inventory(2)

    result = assess(
        replace(
            snapshot,
            observations=(first[0], second[0]),
        ),
        replace(
            expected,
            references=(first[1], second_reference),
        ),
    )

    assert result.state is State.REJECTED
    assert (
        "CONFLICTING_EXPECTED_SOURCE_BINDING"
        in result.reason_codes
    )

    denied(result)


def test_equal_sequence_in_distinct_sources():
    import json

    first = pair(1, formation=Formation.PRIMARY)
    second = pair(2, formation=Formation.SECONDARY)

    second_data = json.loads(second[0].payload)
    second_data["sequence"] = 1

    second_observation = replace(
        second[0],
        payload=encoded(second_data),
    )

    second_reference = replace(
        second[1],
        telemetry_reference=replace(
            second[1].telemetry_reference,
            expected_sequence=1,
        ),
    )

    snapshot, expected = inventory(2)

    result = assess(
        replace(
            snapshot,
            observations=(first[0], second_observation),
        ),
        replace(
            expected,
            references=(first[1], second_reference),
        ),
    )

    assert result.state is State.CURRENT_REFERENCE

    denied(result)


@pytest.mark.parametrize("revision", (1, 2, 3))
def test_inventory_revision(revision):
    snapshot, expected = inventory()

    result = assess(
        replace(snapshot, inventory_revision=revision),
        expected,
    )

    required = {
        1: State.STALE,
        2: State.CURRENT_REFERENCE,
        3: State.CONFLICTING,
    }[revision]

    assert result.state is required

    denied(result)


def test_inventory_identity_mismatch():
    snapshot, expected = inventory()

    result = assess(
        replace(snapshot, inventory_id="other-inventory"),
        expected,
    )

    assert result.state is State.CONFLICTING

    denied(result)


@pytest.mark.parametrize("seconds", (1, 60, 3600))
def test_future_inventory_collection(seconds):
    snapshot, expected = inventory()

    result = assess(
        replace(
            snapshot,
            collected_at=NOW+timedelta(seconds=seconds),
        ),
        expected,
    )

    assert result.state is State.REJECTED

    denied(result)


@pytest.mark.parametrize("seconds", (1, 59, 60, 61, 3600))
def test_inventory_collection_freshness(seconds):
    snapshot, expected = inventory()
    collected = NOW-timedelta(seconds=seconds)

    item = snapshot.observations[0]

    import json

    data = json.loads(item.payload)
    data["observed_at"] = collected.isoformat()
    data["received_at"] = collected.isoformat()

    item = replace(
        item,
        payload=encoded(data),
        topology=replace(
            item.topology,
            observed_at=collected,
        ),
        membership=replace(
            item.membership,
            observed_at=collected,
        ),
    )

    result = assess(
        replace(
            snapshot,
            collected_at=collected,
            observations=(item,),
        ),
        expected,
    )

    assert result.state is (
        State.CURRENT_REFERENCE
        if seconds <= 60
        else State.STALE
    )

    denied(result)


def test_event_postdates_collection():
    snapshot, expected = inventory()

    result = assess(
        replace(
            snapshot,
            collected_at=NOW-timedelta(seconds=1),
        ),
        expected,
    )

    assert result.state is State.REJECTED
    assert result.consistent_records == 0

    denied(result)


@pytest.mark.parametrize("field", ("topology", "membership"))
def test_missing_resource_evidence(field):
    snapshot, expected = inventory()

    item = replace(
        snapshot.observations[0],
        **{field: None},
    )

    result = assess(
        replace(snapshot, observations=(item,)),
        expected,
    )

    assert result.state is State.INSUFFICIENT_EVIDENCE

    denied(result)


@pytest.mark.parametrize("raw", (
    b"",
    b"{",
    b"[]",
    b"\xff",
    b'{"x":1,"x":2}',
    b"["*33+b"]"*33,
))
def test_malformed_payload_rejected(raw):
    snapshot, expected = inventory()

    item = replace(
        snapshot.observations[0],
        payload=raw,
    )

    result = assess(
        replace(snapshot, observations=(item,)),
        expected,
    )

    assert result.state is State.REJECTED

    denied(result)


def test_rejected_evidence_overrides_inventory_conflict():
    observation, reference_record = pair(
        1, verification=Verification.REJECTED,
    )

    snapshot, expected = inventory()

    result = assess(
        replace(
            snapshot,
            inventory_revision=3,
            observations=(observation,),
        ),
        replace(expected, references=(reference_record,)),
    )

    assert result.state is State.REJECTED

    denied(result)


def test_inventory_order_independence():
    snapshot, expected = inventory(4)

    first = assess(snapshot, expected)

    second = assess(
        replace(
            snapshot,
            observations=tuple(reversed(snapshot.observations)),
        ),
        replace(
            expected,
            references=tuple(reversed(expected.references)),
        ),
    )

    assert first == second

    denied(first)


@pytest.mark.parametrize("field", (
    "snapshot", "reference", "observation",
))
@pytest.mark.parametrize("value", (
    True, None, 0, 1, "False", [], {},
))
def test_authority_injection(field, value):
    snapshot, expected = inventory()

    records = {
        "snapshot": snapshot,
        "reference": expected,
        "observation": snapshot.observations[0],
    }

    with pytest.raises(ValueError):
        replace(
            records[field],
            execution_authorized=value,
        )


@pytest.mark.parametrize("field", ("snapshot", "reference"))
@pytest.mark.parametrize("value", (
    "", " ", "a"*257, "\x00", "\n", "é",
    None, True, 1, [], {},
))
def test_invalid_inventory_id(field, value):
    snapshot, expected = inventory()

    with pytest.raises((TypeError, ValueError)):
        replace(
            snapshot if field == "snapshot" else expected,
            inventory_id=value,
        )


@pytest.mark.parametrize("field", ("snapshot", "reference"))
@pytest.mark.parametrize("value", (
    0, -1, True, False, 1.0, "2", None,
    2**63, [], {},
))
def test_invalid_inventory_revision(field, value):
    snapshot, expected = inventory()

    with pytest.raises((TypeError, ValueError)):
        replace(
            snapshot if field == "snapshot" else expected,
            inventory_revision=value,
        )


@pytest.mark.parametrize("value", (1, 2**63-1))
def test_inventory_revision_boundaries(value):
    snapshot, expected = inventory()

    result = assess(
        replace(snapshot, inventory_revision=value),
        replace(expected, inventory_revision=value),
    )

    assert result.state is State.CURRENT_REFERENCE

    denied(result)


@pytest.mark.parametrize("value", (
    None, True, 1, "timestamp", NOW.replace(tzinfo=None),
))
def test_invalid_collection_timestamp(value):
    snapshot, expected = inventory()

    with pytest.raises((TypeError, ValueError)):
        replace(snapshot, collected_at=value)


@pytest.mark.parametrize("value", (
    None, True, 1, "timestamp", NOW.replace(tzinfo=None),
))
def test_invalid_evaluation_timestamp(value):
    with pytest.raises((TypeError, ValueError)):
        assess(evaluated_at=value)


@pytest.mark.parametrize("value", (
    None, True, "60", timedelta(0),
    timedelta(seconds=-1), timedelta(days=2),
))
def test_invalid_maximum_age(value):
    with pytest.raises((TypeError, ValueError)):
        assess(maximum_age=value)


@pytest.mark.parametrize("value", (
    None, True, 1, [], {}, "invalid",
))
def test_invalid_observation_collection(value):
    snapshot, expected = inventory()

    with pytest.raises(TypeError):
        replace(snapshot, observations=value)


@pytest.mark.parametrize("value", (
    None, True, 1, [], {}, "invalid",
))
def test_invalid_reference_collection(value):
    snapshot, expected = inventory()

    with pytest.raises(TypeError):
        replace(expected, references=value)


@pytest.mark.parametrize("value", (
    None, True, 1, [], {}, "invalid", bytearray(b"{}"),
))
def test_invalid_payload_types(value):
    snapshot, expected = inventory()

    with pytest.raises(TypeError):
        replace(
            snapshot.observations[0],
            payload=value,
        )


@pytest.mark.parametrize("field", ("topology", "membership"))
@pytest.mark.parametrize("value", (
    True, 1, [], {}, "invalid",
))
def test_invalid_resource_evidence_types(field, value):
    snapshot, expected = inventory()

    with pytest.raises(TypeError):
        replace(
            snapshot.observations[0],
            **{field: value},
        )


def test_payload_limit():
    snapshot, expected = inventory()

    with pytest.raises(ValueError):
        replace(
            snapshot.observations[0],
            payload=b" " * 32769,
        )


@pytest.mark.parametrize("extra", (1, 10, 100))
def test_inventory_record_limit(extra):
    snapshot, expected = inventory()

    with pytest.raises(ValueError):
        replace(
            snapshot,
            observations=snapshot.observations * (
                MAX_TELEMETRY_INVENTORY_RECORDS+extra
            ),
        )


@pytest.mark.parametrize("extra", (1, 10, 100))
def test_reference_record_limit(extra):
    snapshot, expected = inventory()

    with pytest.raises(ValueError):
        replace(
            expected,
            references=expected.references * (
                MAX_TELEMETRY_INVENTORY_RECORDS+extra
            ),
        )


def test_inventory_byte_limit():
    snapshot, expected = inventory()

    item = replace(
        snapshot.observations[0],
        payload=b" " * 32768,
    )

    count = MAX_TELEMETRY_INVENTORY_BYTES//32768+1

    with pytest.raises(ValueError):
        replace(
            snapshot,
            observations=(item,) * count,
        )


def test_exact_inventory_byte_limit():
    snapshot, expected = inventory()

    item = replace(
        snapshot.observations[0],
        payload=b" " * 32768,
    )

    count = MAX_TELEMETRY_INVENTORY_BYTES//32768

    result = replace(
        snapshot,
        observations=(item,) * count,
    )

    assert sum(
        len(item.payload) for item in result.observations
    ) == MAX_TELEMETRY_INVENTORY_BYTES


def test_exact_record_limit():
    snapshot, expected = inventory()

    result = replace(
        snapshot,
        observations=snapshot.observations *
        MAX_TELEMETRY_INVENTORY_RECORDS,
    )

    assert len(result.observations) == (
        MAX_TELEMETRY_INVENTORY_RECORDS
    )


@pytest.mark.parametrize("field", (
    "snapshot", "reference", "observation", "assessment",
))
def test_immutable_inventory_contracts(field):
    snapshot, expected = inventory()

    records = {
        "snapshot": (snapshot, "inventory_id"),
        "reference": (expected, "inventory_id"),
        "observation": (
            snapshot.observations[0], "correlation_id",
        ),
        "assessment": (assess(), "state"),
    }

    record, attribute = records[field]

    with pytest.raises(FrozenInstanceError):
        setattr(record, attribute, "replacement")


def test_default_deny_reference_preserved():
    from backend.app.core.layer2_zones import (
        DEFAULT_DENY_MATRIX,
        ReferenceDecision,
    )

    result = assess()

    assert result.state is State.CURRENT_REFERENCE
    assert len(DEFAULT_DENY_MATRIX) == 144

    for entry in DEFAULT_DENY_MATRIX.values():
        assert getattr(entry, "decision", entry) is (
            ReferenceDecision.DENY
        )

    denied(result)
