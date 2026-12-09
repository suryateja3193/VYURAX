"""Offline comparison of independently referenced telemetry inventories.

This module evaluates supplied history only. It does not authenticate
sources, maintain durable replay state, confirm attacks, or authorize
security operations.
"""

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import StrEnum

from backend.app.core.layer2_telemetry_inventory import (
    TelemetryInventorySnapshot,
    TelemetryInventoryReference,
    TelemetryInventoryAssessment,
    TelemetryInventoryState,
    assess_telemetry_inventory,
)


class TelemetryContinuityState(StrEnum):
    UNCHANGED_REFERENCE = "UNCHANGED_REFERENCE"
    ADVANCED_REFERENCE = "ADVANCED_REFERENCE"
    ANOMALY_DETECTED = "ANOMALY_DETECTED"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    STALE = "STALE"
    CONFLICTING = "CONFLICTING"
    REJECTED = "REJECTED"


class TelemetryAnomalyKind(StrEnum):
    SEQUENCE_GAP = "SEQUENCE_GAP"
    SEQUENCE_REGRESSION = "SEQUENCE_REGRESSION"
    SEQUENCE_REUSE = "SEQUENCE_REUSE"
    EVENT_IDENTITY_CONFLICT = "EVENT_IDENTITY_CONFLICT"
    SOURCE_BINDING_CONFLICT = "SOURCE_BINDING_CONFLICT"
    SOURCE_REVISION_REGRESSION = "SOURCE_REVISION_REGRESSION"
    EVENT_TIME_REGRESSION = "EVENT_TIME_REGRESSION"
    STREAM_NOT_OBSERVED = "STREAM_NOT_OBSERVED"
    RESOURCE_BINDING_CONFLICT = "RESOURCE_BINDING_CONFLICT"


@dataclass(frozen=True, slots=True)
class TelemetryAnomaly:
    kind: TelemetryAnomalyKind
    source_id: str
    stream_id: str
    event_id: str | None = None
    previous_sequence: int | None = None
    current_sequence: int | None = None

    @property
    def threat_confirmed(self):
        return False

    @property
    def execution_authorized(self):
        return False


@dataclass(frozen=True, slots=True)
class TelemetryContinuityAssessment:
    state: TelemetryContinuityState
    reason_codes: tuple[str, ...]
    previous_inventory: TelemetryInventoryAssessment
    current_inventory: TelemetryInventoryAssessment
    new_event_ids: tuple[str, ...]
    repeated_event_ids: tuple[str, ...]
    absent_event_ids: tuple[str, ...]
    anomalies: tuple[TelemetryAnomaly, ...]

    @property
    def execution_authorized(self):
        return False

    @property
    def communication_authorized(self):
        return False

    @property
    def collection_authorized(self):
        return False

    @property
    def persistence_authorized(self):
        return False

    @property
    def source_authenticated(self):
        return False

    @property
    def live_telemetry_verified(self):
        return False

    @property
    def live_inventory_verified(self):
        return False

    @property
    def durable_replay_protection_established(self):
        return False

    @property
    def threat_confirmed(self):
        return False

    @property
    def automatic_recovery_authorized(self):
        return False

    @property
    def automatic_failover_authorized(self):
        return False


def _stream(event):
    return event.source.source_id, event.source.stream_id


def _source_binding(event):
    source = event.source

    return (
        source.source_kind,
        source.tool_identity,
        source.zone_id,
    )


def _event_content(event):
    # Receipt time and declared verification state may be refreshed.
    # They are not treated as intrinsic event content.
    return (
        event.schema_version,
        event.event_id,
        event.source,
        event.category,
        event.severity,
        event.sequence,
        event.source_revision,
        event.observed_at,
        event.evidence_reference,
    )


def _events(assessment):
    output = {}

    for item in assessment.item_assessments:
        event = item.result.ingestion.normalization.event

        if event is not None:
            output[event.event_id] = (event, item.result.resource_id)

    return output


def _anomaly_key(item):
    return (
        item.kind.value,
        item.source_id,
        item.stream_id,
        item.event_id or "",
        item.previous_sequence or 0,
        item.current_sequence or 0,
    )


def assess_telemetry_continuity(
    previous: TelemetryInventorySnapshot,
    current: TelemetryInventorySnapshot,
    *,
    previous_reference: TelemetryInventoryReference,
    current_reference: TelemetryInventoryReference,
    evaluated_at: datetime,
    maximum_age: timedelta,
) -> TelemetryContinuityAssessment:
    """Compare two supplied inventories without operational authority."""

    if type(previous) is not TelemetryInventorySnapshot:
        raise TypeError("Invalid previous inventory.")

    if type(current) is not TelemetryInventorySnapshot:
        raise TypeError("Invalid current inventory.")

    for reference in (previous_reference, current_reference):
        if type(reference) is not TelemetryInventoryReference:
            raise TypeError("Invalid inventory reference.")

    if type(evaluated_at) is not datetime:
        raise TypeError("Invalid evaluation timestamp.")

    if evaluated_at.tzinfo is None or evaluated_at.utcoffset() is None:
        raise ValueError("Evaluation timestamp requires offset.")

    if type(maximum_age) is not timedelta:
        raise TypeError("Invalid maximum evidence age.")

    if not timedelta(0) < maximum_age <= timedelta(days=1):
        raise ValueError("Maximum evidence age must be bounded.")

    now = evaluated_at.astimezone(timezone.utc)

    old = assess_telemetry_inventory(
        previous,
        reference=previous_reference,
        evaluated_at=now,
        maximum_age=maximum_age,
    )

    new = assess_telemetry_inventory(
        current,
        reference=current_reference,
        evaluated_at=now,
        maximum_age=maximum_age,
    )

    reasons = [
        *(f"PREVIOUS_{reason}" for reason in old.reason_codes),
        *(f"CURRENT_{reason}" for reason in new.reason_codes),
    ]

    def finish(state, added=(), repeated=(), absent=(), anomalies=()):
        return TelemetryContinuityAssessment(
            state=state,
            reason_codes=tuple(dict.fromkeys(reasons)),
            previous_inventory=old,
            current_inventory=new,
            new_event_ids=tuple(sorted(added)),
            repeated_event_ids=tuple(sorted(repeated)),
            absent_event_ids=tuple(sorted(absent)),
            anomalies=tuple(sorted(set(anomalies), key=_anomaly_key)),
        )

    states = {old.state, new.state}

    chronology_conflict = False

    if (
        previous.inventory_id != current.inventory_id
        or previous_reference.inventory_id != current_reference.inventory_id
    ):
        reasons.append("INVENTORY_IDENTITY_CHANGED")
        chronology_conflict = True

    if (
        current.inventory_revision < previous.inventory_revision
        or current_reference.inventory_revision <
        previous_reference.inventory_revision
    ):
        reasons.append("INVENTORY_REVISION_REGRESSION")
        chronology_conflict = True

    if current.collected_at < previous.collected_at:
        reasons.append("INVENTORY_COLLECTION_TIME_REGRESSION")
        chronology_conflict = True

    if (
        current.inventory_revision > previous.inventory_revision
        and current.collected_at <= previous.collected_at
    ):
        reasons.append("REVISION_ADVANCED_WITHOUT_COLLECTION_ADVANCE")
        chronology_conflict = True

    if TelemetryInventoryState.REJECTED in states:
        return finish(TelemetryContinuityState.REJECTED)

    if chronology_conflict or TelemetryInventoryState.CONFLICTING in states:
        return finish(TelemetryContinuityState.CONFLICTING)

    if TelemetryInventoryState.STALE in states:
        return finish(TelemetryContinuityState.STALE)

    if TelemetryInventoryState.INSUFFICIENT_EVIDENCE in states:
        return finish(TelemetryContinuityState.INSUFFICIENT_EVIDENCE)

    old_events = _events(old)
    new_events = _events(new)

    added = set(new_events)-set(old_events)
    shared = set(old_events) & set(new_events)
    absent = set(old_events)-set(new_events)

    repeated = set()
    anomalies = []

    def anomaly(kind, event, prior=None):
        source_id, stream_id = _stream(event)

        anomalies.append(TelemetryAnomaly(
            kind=kind,
            source_id=source_id,
            stream_id=stream_id,
            event_id=event.event_id,
            previous_sequence=prior.sequence if prior is not None else None,
            current_sequence=event.sequence,
        ))

    conflict = False

    for event_id in sorted(shared):
        prior, prior_resource = old_events[event_id]
        event, resource = new_events[event_id]

        if _event_content(prior) != _event_content(event):
            anomaly(
                TelemetryAnomalyKind.EVENT_IDENTITY_CONFLICT,
                event,
                prior,
            )

            conflict = True

        elif prior_resource != resource:
            anomaly(
                TelemetryAnomalyKind.RESOURCE_BINDING_CONFLICT,
                event,
                prior,
            )

            conflict = True

        else:
            repeated.add(event_id)

    old_streams = defaultdict(list)
    current_streams = defaultdict(list)

    for event, resource in old_events.values():
        old_streams[_stream(event)].append(event)

    for event, resource in new_events.values():
        current_streams[_stream(event)].append(event)

    prior_bindings = {
        event.source.source_id: _source_binding(event)
        for event, resource in old_events.values()
    }

    for event, resource in new_events.values():
        source_id = event.source.source_id

        if (
            source_id in prior_bindings
            and prior_bindings[source_id] != _source_binding(event)
        ):
            anomaly(TelemetryAnomalyKind.SOURCE_BINDING_CONFLICT, event)
            conflict = True

    for stream in sorted(old_streams):
        prior_events = sorted(
            old_streams[stream],
            key=lambda event: event.sequence,
        )

        high_water = prior_events[-1]

        if stream not in current_streams:
            anomaly(
                TelemetryAnomalyKind.STREAM_NOT_OBSERVED,
                high_water,
            )
            continue

        prior_sequences = {
            event.sequence: event
            for event in prior_events
        }

        cursor = high_water

        candidates = sorted(
            (
                event for event in current_streams[stream]
                if event.event_id in added
            ),
            key=lambda event: event.sequence,
        )

        for event in candidates:
            previous_event = prior_sequences.get(event.sequence)

            if previous_event is not None:
                anomaly(
                    TelemetryAnomalyKind.SEQUENCE_REUSE,
                    event,
                    previous_event,
                )

                conflict = True
                continue

            if event.sequence < high_water.sequence:
                anomaly(
                    TelemetryAnomalyKind.SEQUENCE_REGRESSION,
                    event,
                    high_water,
                )

                conflict = True
                continue

            if event.sequence > cursor.sequence+1:
                anomaly(
                    TelemetryAnomalyKind.SEQUENCE_GAP,
                    event,
                    cursor,
                )

            if event.source_revision < cursor.source_revision:
                anomaly(
                    TelemetryAnomalyKind.SOURCE_REVISION_REGRESSION,
                    event,
                    cursor,
                )

                conflict = True

            if event.observed_at < cursor.observed_at:
                anomaly(
                    TelemetryAnomalyKind.EVENT_TIME_REGRESSION,
                    event,
                    cursor,
                )

            cursor = event

    material_change = bool(
        added or absent or conflict or anomalies
    )

    if (
        material_change
        and current.inventory_revision == previous.inventory_revision
    ):
        reasons.append("MATERIAL_CHANGE_WITHOUT_REVISION_ADVANCE")
        conflict = True

    if conflict:
        reasons.append("HISTORICAL_CONTINUITY_CONFLICT")

        return finish(
            TelemetryContinuityState.CONFLICTING,
            added, repeated, absent, anomalies,
        )

    if anomalies:
        reasons.append("SUPPLIED_CONTINUITY_ANOMALIES_DETECTED")

        return finish(
            TelemetryContinuityState.ANOMALY_DETECTED,
            added, repeated, absent, anomalies,
        )

    if current.inventory_revision > previous.inventory_revision:
        reasons.append("SUPPLIED_REFERENCE_ADVANCED")

        return finish(
            TelemetryContinuityState.ADVANCED_REFERENCE,
            added, repeated, absent,
        )

    reasons.append("SUPPLIED_REFERENCE_UNCHANGED")

    return finish(
        TelemetryContinuityState.UNCHANGED_REFERENCE,
        added, repeated, absent,
    )
