from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone

import pytest

from backend.app.models.layer4_endpoint_models import (
    AssetKey, AssetKind, AssetLifecycle, AssetReference, ObservationOrigin,
    ObservationReference,
)
from backend.app.core.layer4_asset_inventory import AssetInventory
from backend.app.core.layer4_endpoint_telemetry import (
    MAX_TELEMETRY_RECORDS, NormalizedTelemetry, TelemetryAvailability as A,
    TelemetryOutcome as O, TelemetryReason as R, normalize_endpoint_telemetry,
)

NOW = datetime(2026, 12, 11, tzinfo=timezone.utc)
KEY = AssetKey("issuer-1", "asset-1")
ORIGIN = ObservationOrigin.REPORTED


def snapshot(lifecycle=AssetLifecycle.ACTIVE, at=NOW, revision=1):
    return AssetInventory(1, at, (AssetReference(
        KEY, AssetKind.PHYSICAL_ENDPOINT, lifecycle, revision, at),))


def raw(**changes):
    return dict(issuer_reference="issuer-1", asset_id="asset-1", asset_revision=1,
                source_reference="source-1", event_id="event-1", origin="REPORTED",
                occurred_at=NOW.isoformat(), observed_at=NOW.isoformat(),
                evidence_reference="evidence-1", reported_evidence_sha256="a"*64,
                **{}) | changes


def run(records=None, **changes):
    args = dict(records=(raw(),) if records is None else records,
                availability=A.AVAILABLE, source_reference="source-1", origin=ORIGIN,
                inventory=snapshot(), expected_inventory_revision=1, evaluated_at=NOW)
    return normalize_endpoint_telemetry(**(args | changes))


def rejected(result, reason):
    assert result.outcome is O.REJECTED and result.reason is reason
    assert result.observations == ()
    assert result.operational_execution_authorized is False


@pytest.mark.parametrize("origin", list(ObservationOrigin))
def test_normalization(origin):
    value = run((raw(origin=origin.value),), origin=origin)
    assert value.outcome is O.REFERENCE_NORMALIZED
    item, = value.observations
    assert type(item) is ObservationReference and item.asset == KEY
    assert item.origin is origin and item.observed_at == NOW
    assert item.reported_evidence_sha256 == "a"*64
    assert value.reason is R.REFERENCE_ONLY and value.inventory_revision == 1
    for obj in (value, item):
        assert obj.reference_only and obj.human_review_required
        assert not obj.source_provenance_authenticated
        assert not obj.operational_evidence_authenticated
        assert not obj.operationally_authorized
        assert not obj.live_endpoint_enforcement_verified


@pytest.mark.parametrize("availability,outcome,reason", [
    (A.AVAILABLE, O.NO_OBSERVATIONS, R.EMPTY_BATCH),
    (A.UNKNOWN, O.SOURCE_UNKNOWN, R.SOURCE_UNKNOWN),
    (A.UNAVAILABLE, O.SOURCE_UNAVAILABLE, R.SOURCE_UNAVAILABLE),
])
def test_empty_source(availability, outcome, reason):
    value = run((), availability=availability)
    assert (value.outcome, value.reason, value.availability) == (outcome, reason, availability)
    assert value.observations == ()


@pytest.mark.parametrize("availability", [A.UNKNOWN, A.UNAVAILABLE])
def test_unavailable_with_records(availability):
    rejected(run(availability=availability), R.INVALID_BATCH)


@pytest.mark.parametrize("records", [[], {}, "record", 1, True, (raw(),)*(MAX_TELEMETRY_RECORDS+1)])
def test_invalid_batch(records):
    rejected(run(records), R.INVALID_BATCH)


@pytest.mark.parametrize("field", tuple(raw()))
def test_missing_fields(field):
    value = raw(); del value[field]
    rejected(run((value,)), R.INVALID_RECORD)


@pytest.mark.parametrize("value", [None, [], "record", 4, True, raw(extra="x"), {**raw(), 7: "x"}])
def test_invalid_record(value):
    rejected(run((value,)), R.INVALID_RECORD)


@pytest.mark.parametrize("field", ["issuer_reference", "asset_id", "source_reference", "event_id", "evidence_reference"])
@pytest.mark.parametrize("bad", [None, 1, True, "", "../file", "a\n", "a"*129])
def test_invalid_identifiers(field, bad):
    rejected(run((raw(**{field: bad}),)), R.INVALID_RECORD)


@pytest.mark.parametrize("bad", [True, 0, -1, 2**63, "1", 1.0])
def test_invalid_revision(bad):
    rejected(run((raw(asset_revision=bad),)), R.INVALID_RECORD)


@pytest.mark.parametrize("bad", [None, "a"*63, "A"*64, "z"*64, 1])
def test_invalid_digest(bad):
    rejected(run((raw(reported_evidence_sha256=bad),)), R.INVALID_RECORD)


@pytest.mark.parametrize("bad", [None, "REPORTED ", "LIVE_VERIFIED", 1, True])
def test_invalid_origin(bad):
    rejected(run((raw(origin=bad),)), R.INVALID_RECORD)


@pytest.mark.parametrize("field", ["occurred_at", "observed_at"])
@pytest.mark.parametrize("bad", [None, NOW, "2026-12-11", "2026-12-11T00:00:00", "2026-02-30T00:00:00Z",
                                 "2026-12-11T00:00:00+00:60", "2026-12-11T00:00:00.1234567Z"])
def test_invalid_timestamp(field, bad):
    rejected(run((raw(**{field: bad}),)), R.INVALID_RECORD)


def test_offset_normalization():
    value = run((raw(occurred_at="2026-12-11T05:30:00+05:30", observed_at="2026-12-11T00:00:00Z"),))
    assert value.observations[0].occurred_at == value.observations[0].observed_at == NOW


@pytest.mark.parametrize("seconds,outcome,reason", [
    (0, O.REFERENCE_NORMALIZED, R.REFERENCE_ONLY),
    (299, O.REFERENCE_NORMALIZED, R.REFERENCE_ONLY),
    (300, O.REJECTED, R.STALE_REFERENCE),
    (301, O.REJECTED, R.STALE_REFERENCE),
])
def test_occurrence_freshness(seconds, outcome, reason):
    item = raw(occurred_at=(NOW-timedelta(seconds=seconds)).isoformat())
    result = run((item,))
    assert (result.outcome, result.reason) == (outcome, reason)


def test_future_observation():
    rejected(run((raw(observed_at=(NOW+timedelta(seconds=1)).isoformat()),)), R.FUTURE_REFERENCE)


def test_reversed_observation_time():
    rejected(run((raw(observed_at=(NOW-timedelta(seconds=1)).isoformat()),)), R.INVALID_RECORD)


@pytest.mark.parametrize("lifecycle", [x for x in AssetLifecycle if x is not AssetLifecycle.ACTIVE])
def test_inactive_asset(lifecycle):
    rejected(run(inventory=snapshot(lifecycle)), R.INACTIVE_ASSET)


@pytest.mark.parametrize("field", ["issuer_reference", "asset_id"])
def test_unknown_asset(field):
    rejected(run((raw(**{field: "other"}),)), R.UNKNOWN_ASSET)


def test_binding_failures():
    rejected(run((raw(source_reference="other"),)), R.SOURCE_BINDING_MISMATCH)
    rejected(run((raw(origin="SYNTHETIC_LABORATORY"),)), R.ORIGIN_BINDING_MISMATCH)
    rejected(run(expected_inventory_revision=2), R.INVENTORY_REVISION_MISMATCH)
    rejected(run((raw(asset_revision=2),)), R.ASSET_REVISION_MISMATCH)


@pytest.mark.parametrize("seconds,reason", [(-300, R.STALE_REFERENCE), (1, R.FUTURE_REFERENCE)])
def test_inventory_freshness(seconds, reason):
    rejected(run(inventory=snapshot(at=NOW+timedelta(seconds=seconds))), reason)


def test_individual_asset_stale():
    asset = snapshot(at=NOW-timedelta(seconds=300)).assets[0]
    rejected(run(inventory=AssetInventory(2, NOW, (asset,)), expected_inventory_revision=2), R.STALE_REFERENCE)


def test_atomic_rejection():
    rejected(run((raw(), raw(event_id="second", asset_id="unknown"))), R.UNKNOWN_ASSET)


def test_capacity_and_duplicate_retention():
    value = run((raw(),)*MAX_TELEMETRY_RECORDS)
    assert len(value.observations) == MAX_TELEMETRY_RECORDS
    assert value.observations[0] == value.observations[-1]


def test_detached_immutable_result():
    data = raw(); value = run((data,)); data["event_id"] = "changed"
    assert value.observations[0].event_id == "event-1"
    with pytest.raises(FrozenInstanceError):
        value.reason = R.INVALID_RECORD


def test_parallel_detached_calls():
    with ThreadPoolExecutor(max_workers=4) as pool:
        values = list(pool.map(lambda _: run(), range(12)))
    assert all(v == values[0] for v in values)


@pytest.mark.parametrize("changes", [dict(availability="AVAILABLE"), dict(origin="REPORTED"),
    dict(source_reference="../x"), dict(expected_inventory_revision=True),
    dict(evaluated_at=NOW.replace(tzinfo=None)), dict(inventory=object())])
def test_invalid_context(changes):
    with pytest.raises((TypeError, ValueError)):
        run(**changes)


def test_result_invariants():
    value = run()
    with pytest.raises(ValueError):
        replace(value, observations=())
    with pytest.raises(ValueError):
        replace(value, outcome=O.REJECTED)
    with pytest.raises(ValueError):
        replace(value, availability=A.UNKNOWN)
    with pytest.raises(ValueError):
        replace(value, reason=R.INVALID_BATCH)
