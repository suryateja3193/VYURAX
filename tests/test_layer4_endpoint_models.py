from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone

import pytest

from backend.app.models.layer4_endpoint_models import (
    MAX_REVISION, MAX_PROCESS_ID, AssetKey, AssetKind,
    AssetLifecycle, AssetReference, WorkloadReference,
    ProcessReference, ProcessState, FileIntegrityReference,
    ObservationReference, ObservationOrigin,
)

NOW = datetime(2026, 12, 11, tzinfo=timezone.utc)
KEY = AssetKey("issuer-1", "asset-1")
DIGEST = "a" * 64


def examples():
    return (
        AssetReference(KEY, AssetKind.PHYSICAL_ENDPOINT,
                       AssetLifecycle.ACTIVE, 1, NOW),
        WorkloadReference(KEY, 1, "workload-1", "deployment-1", 1, NOW),
        ProcessReference(KEY, 1, "execution-1", 42, "executable-1",
                         ProcessState.RUNNING, NOW, NOW),
        FileIntegrityReference(KEY, 1, "object-1", 1, DIGEST, NOW),
        ObservationReference(KEY, 1, "source-1", "event-1",
                             ObservationOrigin.REPORTED, NOW, NOW,
                             "evidence-1", DIGEST),
    )


@pytest.mark.parametrize("kind", list(AssetKind))
@pytest.mark.parametrize("lifecycle", list(AssetLifecycle))
def test_asset_enums(kind, lifecycle):
    item = replace(examples()[0], kind=kind, lifecycle=lifecycle)
    assert item.kind is kind and item.lifecycle is lifecycle


@pytest.mark.parametrize("field", ["issuer_reference", "asset_id"])
@pytest.mark.parametrize("invalid", [None, True, 1, "", " a", "a ",
                                     "a/b", "../x", "a\n", "a\x00", "é", "a"*129])
def test_asset_key_rejects_invalid_reference(field, invalid):
    with pytest.raises((ValueError, TypeError)):
        replace(KEY, **{field: invalid})


def test_asset_identity_includes_issuer():
    assert KEY != replace(KEY, issuer_reference="issuer-2")
    assert len({KEY, replace(KEY, issuer_reference="issuer-2")}) == 2
    assert AssetKey("a", "b"*128).asset_id == "b"*128


@pytest.mark.parametrize("index", range(5))
@pytest.mark.parametrize("invalid", [0, -1, True, 1.0, "1", MAX_REVISION+1])
def test_invalid_revision(index, invalid):
    item = examples()[index]
    field = "revision" if index == 0 else "asset_revision"
    with pytest.raises(ValueError):
        replace(item, **{field: invalid})


@pytest.mark.parametrize("index", range(5))
def test_revision_upper_bound(index):
    item = examples()[index]
    field = "revision" if index == 0 else "asset_revision"
    assert getattr(replace(item, **{field: MAX_REVISION}), field) == MAX_REVISION


@pytest.mark.parametrize("index", range(5))
@pytest.mark.parametrize("invalid", [NOW.replace(tzinfo=None), "2026-12-11", None])
def test_invalid_observation_timestamp(index, invalid):
    with pytest.raises(ValueError):
        replace(examples()[index], observed_at=invalid)


@pytest.mark.parametrize("index", range(5))
def test_timestamp_normalization(index):
    offset = timezone(timedelta(hours=5, minutes=30))
    item = replace(examples()[index], observed_at=NOW.astimezone(offset))
    assert item.observed_at == NOW
    assert item.observed_at.tzinfo is timezone.utc


@pytest.mark.parametrize("index", range(5))
def test_reference_boundaries(index):
    item = examples()[index]
    assert item.reference_only is True
    assert item.human_review_required is True
    for flag in ("source_provenance_authenticated", "operational_evidence_authenticated",
                 "operationally_authorized", "operational_execution_authorized",
                 "live_endpoint_enforcement_verified"):
        assert getattr(item, flag) is False
        with pytest.raises((ValueError, TypeError)):
            replace(item, **{flag: True})
    with pytest.raises(FrozenInstanceError):
        item.operational_execution_authorized = True
    assert not hasattr(item, "__dict__")


@pytest.mark.parametrize("index", range(5))
def test_asset_binding_type(index):
    field = "key" if index == 0 else "asset"
    with pytest.raises(TypeError):
        replace(examples()[index], **{field: "asset-1"})


@pytest.mark.parametrize("index,field,value", [
    (0, "kind", "PHYSICAL_ENDPOINT"), (0, "lifecycle", "ACTIVE"),
    (2, "state", "RUNNING"), (4, "origin", "REPORTED"),
])
def test_enum_not_coerced(index, field, value):
    with pytest.raises(TypeError):
        replace(examples()[index], **{field: value})


@pytest.mark.parametrize("index,field", [
    (1, "workload_id"), (1, "deployment_instance"),
    (2, "execution_instance"), (2, "executable_reference"),
    (2, "parent_instance"), (3, "object_reference"),
    (4, "source_reference"), (4, "event_id"), (4, "evidence_reference"),
])
@pytest.mark.parametrize("invalid", ["", "../x", "a\n", "a"*129])
def test_invalid_opaque_reference(index, field, invalid):
    with pytest.raises(ValueError):
        replace(examples()[index], **{field: invalid})


@pytest.mark.parametrize("index", [1, 3])
@pytest.mark.parametrize("invalid", [0, True, -1, MAX_REVISION+1])
def test_configuration_revision(index, invalid):
    with pytest.raises(ValueError):
        replace(examples()[index], configuration_revision=invalid)


@pytest.mark.parametrize("invalid", [0, -1, True, 1.0, MAX_PROCESS_ID+1])
def test_process_id_bounds(invalid):
    with pytest.raises(ValueError):
        replace(examples()[2], process_id=invalid)


def test_process_identity_and_parent():
    item = examples()[2]
    assert item != replace(item, execution_instance="execution-2")
    assert replace(item, parent_instance="parent-1").parent_instance == "parent-1"
    assert replace(item, process_id=MAX_PROCESS_ID).process_id == MAX_PROCESS_ID
    with pytest.raises(ValueError):
        replace(item, parent_instance=item.execution_instance)


@pytest.mark.parametrize("state", list(ProcessState))
def test_process_states(state):
    assert replace(examples()[2], state=state).state is state


@pytest.mark.parametrize("index,field", [(2, "started_at"), (4, "occurred_at")])
def test_invalid_temporal_order(index, field):
    with pytest.raises(ValueError):
        replace(examples()[index], **{field: NOW+timedelta(seconds=1)})


@pytest.mark.parametrize("index,field", [(3,"reported_sha256"), (4,"reported_evidence_sha256")])
@pytest.mark.parametrize("invalid", [None, True, "A"*64, "a"*63, "g"*64, "a"*65])
def test_invalid_digest(index, field, invalid):
    with pytest.raises(ValueError):
        replace(examples()[index], **{field: invalid})


@pytest.mark.parametrize("origin", list(ObservationOrigin))
def test_observation_origin(origin):
    item = replace(examples()[4], origin=origin)
    assert item.origin is origin
    assert not item.operational_evidence_authenticated
