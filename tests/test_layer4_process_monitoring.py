from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
import runpy

import pytest

from backend.app.models.layer4_endpoint_models import (
    AssetKey, AssetLifecycle, ObservationOrigin, ProcessReference, ProcessState,
)
from backend.app.core.layer4_endpoint_telemetry import (
    NormalizedTelemetry, TelemetryAvailability, TelemetryOutcome, TelemetryReason,
)
from backend.app.core.layer4_process_monitoring import (
    ProcessObservation, ProcessOutcome as O, ProcessReason as R,
    assess_process_references,
)

H = runpy.run_path(str(Path(__file__).with_name("test_layer4_endpoint_telemetry.py")))
NOW, KEY = H["NOW"], H["KEY"]
S = ProcessState


def at(seconds):
    return NOW + timedelta(seconds=seconds)


def raw(when=0, event="event-1", **changes):
    return H["raw"](event_id=event, occurred_at=at(when).isoformat(),
                    observed_at=at(when).isoformat()) | changes


def telemetry(*records, **changes):
    return H["run"](tuple(records), **changes)


def entry(obs, **changes):
    args = dict(asset=obs.asset, asset_revision=obs.asset_revision,
                execution_instance="exec-1", process_id=17, executable_reference="exe-1",
                state=S.RUNNING, started_at=at(-100), observed_at=obs.observed_at)
    return ProcessObservation(ProcessReference(**(args | changes)), obs)


def assess(entries, upstream, **changes):
    args = dict(entries=entries, telemetry=upstream, inventory=H["snapshot"](), evaluated_at=NOW)
    return assess_process_references(**(args | changes))


def reject(value, reason):
    assert value.outcome is O.REJECTED and value.reason is reason
    assert value.observations == () and value.unresolved_parents == 0
    assert not value.operational_execution_authorized


@pytest.mark.parametrize("state", list(S))
def test_state(state):
    up = telemetry(raw())
    item = entry(up.observations[0], state=state)
    result = assess((item,), up)
    assert result.outcome is O.REFERENCE_VALIDATED and result.reason is R.REFERENCE_ONLY
    assert result.observations == (item,) and result.observations[0] is not item
    assert result.unresolved_parents == 0
    assert result.reference_only and result.human_review_required
    assert not result.live_process_collection_verified
    assert not result.process_evidence_binding_authenticated
    assert not result.process_termination_authorized
    assert not result.operationally_authorized
    assert not result.source_provenance_authenticated


@pytest.mark.parametrize("availability,outcome,reason", [
    (TelemetryAvailability.AVAILABLE, O.UNKNOWN, R.NO_PROCESS_OBSERVATIONS),
    (TelemetryAvailability.UNKNOWN, O.UNKNOWN, R.SOURCE_UNKNOWN),
    (TelemetryAvailability.UNAVAILABLE, O.UNAVAILABLE, R.SOURCE_UNAVAILABLE),
])
def test_empty(availability, outcome, reason):
    up = telemetry(availability=availability)
    result = assess((), up)
    assert result.outcome is outcome and result.reason is reason
    assert result.observations == ()


def test_upstream_rejected():
    up = telemetry(raw(asset_revision=2))
    reject(assess((), up), R.UPSTREAM_REJECTED)


@pytest.mark.parametrize("bad", [[], {}, None, True, "invalid", (None,), (False,)])
def test_bad_entries(bad):
    up = telemetry(raw())
    reject(assess(bad, up), R.INVALID_REFERENCE)


@pytest.mark.parametrize("bad", [None, {}, [], True, "invalid"])
def test_bad_telemetry(bad):
    reject(assess((), bad), R.INVALID_REFERENCE)


@pytest.mark.parametrize("field,value", [
    ("asset", AssetKey("other", "asset-1")), ("asset_revision", 2),
    ("observed_at", at(-1)), ("started_at", at(1)),
])
def test_entry_binding(field, value):
    up = telemetry(raw())
    obs = up.observations[0]
    # Construct a valid ProcessReference separately to isolate binding.
    args = dict(asset=obs.asset, asset_revision=1, execution_instance="exec-1",
                process_id=17, executable_reference="exe-1", state=S.RUNNING,
                started_at=at(-100), observed_at=NOW)
    args[field] = value
    if field == "started_at":
        args["observed_at"] = at(1)
    process = ProcessReference(**args)
    with pytest.raises(ValueError):
        ProcessObservation(process, obs)


@pytest.mark.parametrize("field,value", [
    ("event_id", "other-event"), ("source_reference", "other-source"),
    ("evidence_reference", "other-evidence"), ("reported_evidence_sha256", "b"*64),
    ("origin", ObservationOrigin.SYNTHETIC_LABORATORY),
])
def test_observation_mismatch(field, value):
    up = telemetry(raw())
    obs = replace(up.observations[0], **{field:value})
    reject(assess((entry(obs),), up), R.OBSERVATION_BINDING_MISMATCH)


def test_count_and_order():
    up = telemetry(raw(event="a"), raw(event="b"))
    a,b = (entry(x) for x in up.observations)
    for values in ((), (a,), (b,a), (a,b,b)):
        reject(assess(values, up), R.OBSERVATION_BINDING_MISMATCH)


@pytest.mark.parametrize("field,value", [
    ("reference_only", False), ("human_review_required", False),
    ("source_provenance_authenticated", True), ("operationally_authorized", True),
    ("operational_execution_authorized", True), ("operational_evidence_authenticated", True),
    ("live_endpoint_enforcement_verified", True),
])
@pytest.mark.parametrize("target", ["upstream", "entry", "process", "observation"])
def test_boundary_rejection(field, value, target):
    up = telemetry(raw())
    item = entry(up.observations[0])
    obj = {"upstream":up, "entry":item, "process":item.process,
           "observation":item.observation}[target]
    object.__setattr__(obj, field, value)
    reject(assess((item,), up), R.INVALID_REFERENCE)


@pytest.mark.parametrize("field,value", [
    ("execution_instance", ""), ("process_id", True),
    ("executable_reference", "../bad"), ("state", "RUNNING"),
    ("parent_instance", "exec-1"), ("started_at", at(1)),
])
def test_tampered_process(field, value):
    up = telemetry(raw())
    item = entry(up.observations[0])
    object.__setattr__(item.process, field, value)
    reject(assess((item,), up), R.INVALID_REFERENCE)


def test_context_mismatch():
    up = telemetry(raw())
    item = entry(up.observations[0])
    reject(assess((item,), up, evaluated_at=at(1)), R.CONTEXT_MISMATCH)
    reject(assess((item,), replace(up, inventory_revision=2)), R.CONTEXT_MISMATCH)


@pytest.mark.parametrize("changes", [
    {"asset_revision":2}, {"occurred_at":at(-300), "observed_at":at(-300)},
    {"occurred_at":at(1), "observed_at":at(1)}, {"asset":AssetKey("other","missing")},
])
def test_fabricated_normalized_observations(changes):
    up = telemetry(raw())
    obs = replace(up.observations[0], **changes)
    forged = replace(up, observations=(obs,))
    item = entry(obs, started_at=min(at(-100),obs.occurred_at))
    reject(assess((item,), forged), R.TELEMETRY_REVALIDATION_FAILED)


def test_revalidate_inventory():
    up = telemetry(raw())
    reject(assess((entry(up.observations[0]),), up,
                  inventory=H["snapshot"](lifecycle=AssetLifecycle.INACTIVE)),
           R.TELEMETRY_REVALIDATION_FAILED)


@pytest.mark.parametrize("field,value", [
    ("process_id",18), ("executable_reference","exe-2"),
    ("started_at",at(-101)), ("parent_instance","parent-1"),
])
def test_identity_conflict(field, value):
    up = telemetry(raw(-1,"a"),raw(0,"b"))
    a,b = up.observations
    reject(assess((entry(a),entry(b,**{field:value})),up),R.EXECUTION_IDENTITY_CONFLICT)


@pytest.mark.parametrize("later", [S.RUNNING,S.SUSPENDED,S.UNKNOWN])
def test_terminal_exit(later):
    up = telemetry(raw(-1,"a"),raw(0,"b"))
    a,b = up.observations
    reject(assess((entry(a,state=S.EXITED),entry(b,state=later)),up),R.STATE_CONFLICT)


def test_same_time_conflict():
    up = telemetry(raw(0,"a"),raw(0,"b"))
    a,b = up.observations
    reject(assess((entry(a,state=S.RUNNING),entry(b,state=S.SUSPENDED)),up),R.STATE_CONFLICT)


def test_chronology_and_duplicates():
    up = telemetry(raw(0,"b"),raw(-1,"a"),raw(-1,"a"))
    a,b,c = up.observations
    entries=(entry(a,state=S.EXITED),entry(b),entry(c))
    result=assess(entries,up)
    assert result.outcome is O.REFERENCE_VALIDATED and result.observations == entries


@pytest.mark.parametrize("state", [S.RUNNING,S.SUSPENDED,S.UNKNOWN])
def test_pid_overlap(state):
    up = telemetry(raw(-30,"a"),raw(0,"b"))
    a,b=up.observations
    reject(assess((entry(a,state=state),entry(b,execution_instance="exec-2",started_at=at(-20))),up),
           R.PID_REUSE_CONFLICT)


@pytest.mark.parametrize("start,valid", [(-31,False),(-30,True),(-29,True),(-100,False)])
def test_pid_reuse(start,valid):
    up = telemetry(raw(-30,"a"),raw(0,"b"))
    a,b=up.observations
    result=assess((entry(a,state=S.EXITED),entry(b,execution_instance="exec-2",started_at=at(start))),up)
    if valid:
        assert result.outcome is O.REFERENCE_VALIDATED
    else:
        reject(result,R.PID_REUSE_CONFLICT)


def test_parent_unknown():
    up=telemetry(raw())
    result=assess((entry(up.observations[0],parent_instance="missing"),),up)
    assert result.outcome is O.REFERENCE_VALIDATED and result.unresolved_parents==1


@pytest.mark.parametrize("parent_start,parent_state,child_start,valid",[
    (-90,S.RUNNING,-80,True),(-90,S.RUNNING,-95,False),
    (-90,S.EXITED,-10,False),(-90,S.EXITED,-40,True),
])
def test_parent_relationship(parent_start,parent_state,child_start,valid):
    up=telemetry(raw(-30,"a"),raw(0,"b"))
    a,b=up.observations
    result=assess((entry(a,execution_instance="parent",state=parent_state,started_at=at(parent_start)),
                   entry(b,process_id=18,parent_instance="parent",started_at=at(child_start))),up)
    if valid:
        assert result.outcome is O.REFERENCE_VALIDATED and result.unresolved_parents==0
    else:
        reject(result,R.PARENT_CONFLICT)


def test_parent_cycle():
    up=telemetry(raw(0,"a"),raw(0,"b"))
    a,b=up.observations
    reject(assess((entry(a,parent_instance="exec-2"),
                   entry(b,execution_instance="exec-2",process_id=18,parent_instance="exec-1")),up),R.PARENT_CONFLICT)


def test_capacity():
    up=telemetry(*(raw(event=f"event-{i}") for i in range(256)))
    entries=tuple(entry(obs,execution_instance=f"exec-{i}",process_id=i+1)
                  for i,obs in enumerate(up.observations))
    assert len(assess(entries,up).observations)==256
    reject(assess(entries+(entries[0],),up),R.INVALID_REFERENCE)


def test_concurrent_detached_assessment():
    up=telemetry(raw())
    entries=(entry(up.observations[0]),)
    with ThreadPoolExecutor(max_workers=4) as executor:
        results=list(executor.map(lambda _:assess(entries,up),range(16)))
    assert all(result==results[0] for result in results)
    assert len({id(result.observations[0]) for result in results})==16
    with pytest.raises(FrozenInstanceError):
        results[0].reason=R.INVALID_REFERENCE


@pytest.mark.parametrize("field,value", [
    ("availability", TelemetryAvailability.UNAVAILABLE),
    ("reason", TelemetryReason.SOURCE_UNKNOWN),
])
def test_inconsistent_empty_upstream(field, value):
    up=telemetry()
    reject(assess((),replace(up,**{field:value})),R.INVALID_REFERENCE)


@pytest.mark.parametrize("field,value", [
    ("source_reference","other-source"),
    ("origin",ObservationOrigin.SYNTHETIC_LABORATORY),
])
def test_mixed_source_or_origin(field,value):
    up=telemetry(raw(event="a"),raw(event="b"))
    a,b=up.observations
    b=replace(b,**{field:value})
    reject(assess((entry(a),entry(b)),replace(up,observations=(a,b))),
           R.TELEMETRY_REVALIDATION_FAILED)


def test_pid_reuse_requires_exit_observed_before_start():
    up=telemetry(raw(-30,"a",observed_at=at(-10).isoformat()),raw(0,"b"))
    a,b=up.observations
    reject(assess((entry(a,state=S.EXITED),
                   entry(b,execution_instance="exec-2",started_at=at(-20))),up),
           R.PID_REUSE_CONFLICT)
