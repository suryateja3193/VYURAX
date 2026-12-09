"""Bounded offline inventory of supplied Layer 2 telemetry.

Inventory consistency is not live verification, authentication,
durable ingestion, threat confirmation, or operational authority.
"""

from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import StrEnum

from backend.app.core.layer2_membership import ZoneMembership

from backend.app.core.layer2_topology import TopologyObservation

from backend.app.core.layer2_telemetry import (
    MAX_TELEMETRY_SEQUENCE,
)

from backend.app.core.layer2_telemetry_ingestion import (
    MAX_TELEMETRY_PAYLOAD_BYTES,
)

from backend.app.core.layer2_telemetry_correlation import (
    TelemetryCorrelationReference,
    TelemetryCorrelationResult,
    TelemetryCorrelationState,
    correlate_telemetry,
)


MAX_TELEMETRY_INVENTORY_RECORDS = 1024
MAX_TELEMETRY_INVENTORY_BYTES = 8 * 1024 * 1024


class TelemetryInventoryState(StrEnum):
    CURRENT_REFERENCE = "CURRENT_REFERENCE"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    STALE = "STALE"
    CONFLICTING = "CONFLICTING"
    REJECTED = "REJECTED"


_PRECEDENCE = (
    TelemetryInventoryState.REJECTED,
    TelemetryInventoryState.CONFLICTING,
    TelemetryInventoryState.STALE,
    TelemetryInventoryState.INSUFFICIENT_EVIDENCE,
    TelemetryInventoryState.CURRENT_REFERENCE,
)


def _identity(value, field):
    if type(value) is not str:
        raise TypeError(f"Invalid {field} type.")

    if (
        not value
        or len(value) > 256
        or not all(33 <= ord(char) <= 126 for char in value)
    ):
        raise ValueError(f"Invalid {field}.")

    return value


def _revision(value):
    if type(value) is not int:
        raise TypeError("Invalid inventory revision type.")

    if not 1 <= value <= MAX_TELEMETRY_SEQUENCE:
        raise ValueError("Invalid inventory revision.")

    return value


def _timestamp(value):
    if type(value) is not datetime:
        raise TypeError("Invalid timestamp type.")

    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("Timestamp requires a known offset.")

    return value.astimezone(timezone.utc)


@dataclass(frozen=True, slots=True)
class TelemetryInventoryObservation:
    correlation_id: str
    payload: bytes
    topology: TopologyObservation | None
    membership: ZoneMembership | None
    execution_authorized: bool = False

    def __post_init__(self):
        _identity(self.correlation_id, "correlation_id")

        if type(self.payload) is not bytes:
            raise TypeError("Invalid telemetry payload.")

        if len(self.payload) > MAX_TELEMETRY_PAYLOAD_BYTES:
            raise ValueError("Telemetry payload exceeds limit.")

        if (
            self.topology is not None
            and type(self.topology) is not TopologyObservation
        ):
            raise TypeError("Invalid topology observation.")

        if (
            self.membership is not None
            and type(self.membership) is not ZoneMembership
        ):
            raise TypeError("Invalid membership observation.")

        if self.execution_authorized is not False:
            raise ValueError("Execution authority prohibited.")


@dataclass(frozen=True, slots=True)
class TelemetryInventorySnapshot:
    inventory_id: str
    inventory_revision: int
    collected_at: datetime
    observations: tuple[TelemetryInventoryObservation, ...]
    execution_authorized: bool = False

    def __post_init__(self):
        _identity(self.inventory_id, "inventory_id")
        _revision(self.inventory_revision)

        object.__setattr__(
            self,
            "collected_at",
            _timestamp(self.collected_at),
        )

        if type(self.observations) is not tuple:
            raise TypeError("Observations require an immutable tuple.")

        if len(self.observations) > MAX_TELEMETRY_INVENTORY_RECORDS:
            raise ValueError("Inventory record limit exceeded.")

        if any(
            type(item) is not TelemetryInventoryObservation
            for item in self.observations
        ):
            raise TypeError("Invalid inventory observation.")

        if sum(
            len(item.payload) for item in self.observations
        ) > MAX_TELEMETRY_INVENTORY_BYTES:
            raise ValueError("Inventory byte limit exceeded.")

        if self.execution_authorized is not False:
            raise ValueError("Execution authority prohibited.")


@dataclass(frozen=True, slots=True)
class TelemetryInventoryReference:
    inventory_id: str
    inventory_revision: int
    references: tuple[TelemetryCorrelationReference, ...]
    execution_authorized: bool = False

    def __post_init__(self):
        _identity(self.inventory_id, "inventory_id")
        _revision(self.inventory_revision)

        if type(self.references) is not tuple:
            raise TypeError("References require an immutable tuple.")

        if len(self.references) > MAX_TELEMETRY_INVENTORY_RECORDS:
            raise ValueError("Reference inventory limit exceeded.")

        if any(
            type(item) is not TelemetryCorrelationReference
            for item in self.references
        ):
            raise TypeError("Invalid correlation reference.")

        if self.execution_authorized is not False:
            raise ValueError("Execution authority prohibited.")


@dataclass(frozen=True, slots=True)
class TelemetryInventoryItemAssessment:
    correlation_id: str
    result: TelemetryCorrelationResult


@dataclass(frozen=True, slots=True)
class TelemetryInventoryAssessment:
    state: TelemetryInventoryState
    reason_codes: tuple[str, ...]
    expected_records: int
    observed_records: int
    consistent_records: int
    missing_correlations: tuple[str, ...]
    unexpected_correlations: tuple[str, ...]
    duplicate_correlations: tuple[str, ...]
    item_assessments: tuple[TelemetryInventoryItemAssessment, ...]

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
    def live_resource_ownership_verified(self):
        return False

    @property
    def automatic_recovery_authorized(self):
        return False

    @property
    def automatic_failover_authorized(self):
        return False

    @property
    def threat_confirmed(self):
        return False

    @property
    def inventory_consistent(self):
        return self.state is TelemetryInventoryState.CURRENT_REFERENCE


def _duplicates(values):
    return tuple(sorted(
        key for key, count in Counter(values).items()
        if count > 1
    ))


def _stream_key(source):
    return (
        source.source_id,
        source.stream_id,
    )


def assess_telemetry_inventory(
    snapshot: TelemetryInventorySnapshot,
    *,
    reference: TelemetryInventoryReference,
    evaluated_at: datetime,
    maximum_age: timedelta,
) -> TelemetryInventoryAssessment:
    """Assess all uniquely matched supplied inventory observations."""

    if type(snapshot) is not TelemetryInventorySnapshot:
        raise TypeError("Invalid telemetry inventory snapshot.")

    if type(reference) is not TelemetryInventoryReference:
        raise TypeError("Invalid telemetry inventory reference.")

    now = _timestamp(evaluated_at)

    if type(maximum_age) is not timedelta:
        raise TypeError("Invalid maximum evidence age.")

    if not timedelta(0) < maximum_age <= timedelta(days=1):
        raise ValueError("Maximum evidence age must be bounded.")

    states = {TelemetryInventoryState.CURRENT_REFERENCE}
    reasons = []

    def mark(state, reason):
        states.add(state)
        reasons.append(reason)

    def conflict(reason):
        mark(TelemetryInventoryState.CONFLICTING, reason)

    def reject(reason):
        mark(TelemetryInventoryState.REJECTED, reason)

    def stale(reason):
        mark(TelemetryInventoryState.STALE, reason)

    def insufficient(reason):
        mark(TelemetryInventoryState.INSUFFICIENT_EVIDENCE, reason)

    if snapshot.inventory_id != reference.inventory_id:
        conflict("INVENTORY_ID_MISMATCH")

    if snapshot.inventory_revision > reference.inventory_revision:
        conflict("UNEXPECTED_FUTURE_INVENTORY_REVISION")

    elif snapshot.inventory_revision < reference.inventory_revision:
        stale("STALE_INVENTORY_REVISION")

    if snapshot.collected_at > now:
        reject("FUTURE_INVENTORY_COLLECTION")

    elif now-snapshot.collected_at > maximum_age:
        stale("STALE_INVENTORY_COLLECTION")

    if not reference.references:
        insufficient("EMPTY_REFERENCE_INVENTORY")

    if not snapshot.observations:
        insufficient("EMPTY_OBSERVED_INVENTORY")

    expected_counts = Counter(
        item.correlation_id for item in reference.references
    )

    observed_counts = Counter(
        item.correlation_id for item in snapshot.observations
    )

    duplicate_ids = tuple(sorted(
        {
            key for key, count in expected_counts.items()
            if count > 1
        } | {
            key for key, count in observed_counts.items()
            if count > 1
        }
    ))

    if duplicate_ids:
        conflict("DUPLICATE_CORRELATION_ID")

    missing = tuple(sorted(
        set(expected_counts)-set(observed_counts)
    ))

    unexpected = tuple(sorted(
        set(observed_counts)-set(expected_counts)
    ))

    if missing:
        insufficient("EXPECTED_CORRELATIONS_MISSING")

    if unexpected:
        conflict("UNEXPECTED_CORRELATIONS_PRESENT")

    expected_events = [
        item.telemetry_reference
        for item in reference.references
    ]

    if _duplicates(
        item.event_id for item in expected_events
    ):
        conflict("DUPLICATE_EXPECTED_EVENT_ID")

    if _duplicates(
        (
            _stream_key(item.source),
            item.expected_sequence,
        )
        for item in expected_events
    ):
        conflict("DUPLICATE_EXPECTED_STREAM_SEQUENCE")

    # A source identifier cannot represent contradictory tool,
    # component, zone, formation, or source-kind identities.
    # Different streams for the same source are permitted.
    source_bindings = {}
    expected_streams = {}

    for item in expected_events:
        source = item.source

        binding = (
            source.source_kind,
            source.tool_identity,
            source.zone_id,
        )

        existing = source_bindings.setdefault(
            source.source_id,
            binding,
        )

        if existing != binding:
            conflict("CONFLICTING_EXPECTED_SOURCE_BINDING")

        key = _stream_key(source)

        existing_source = expected_streams.setdefault(
            key,
            source,
        )

        if existing_source != source:
            conflict("CONFLICTING_EXPECTED_STREAM_BINDING")

    expected_map = {
        item.correlation_id: item
        for item in reference.references
        if expected_counts[item.correlation_id] == 1
    }

    observed_map = {
        item.correlation_id: item
        for item in snapshot.observations
        if observed_counts[item.correlation_id] == 1
    }

    # Do not resolve duplicate identities by selecting the
    # first or last record. Ambiguous records remain excluded.
    matched = sorted(set(expected_map) & set(observed_map))

    assessments = []
    normalized_events = []
    consistent = 0

    for key in matched:
        item = observed_map[key]

        result = correlate_telemetry(
            item.payload,
            reference=expected_map[key],
            topology=item.topology,
            membership=item.membership,
            evaluated_at=now,
            maximum_age=maximum_age,
        )

        states.add(
            TelemetryInventoryState(result.state.value)
        )

        for reason in result.reason_codes:
            reasons.append(f"ITEM_{key}:{reason}")

        assessments.append(
            TelemetryInventoryItemAssessment(key, result)
        )

        event = result.ingestion.normalization.event
        chronology_valid = True

        if event is not None:
            normalized_events.append(event)

            if (
                event.observed_at > snapshot.collected_at
                or event.received_at > snapshot.collected_at
            ):
                reject(f"ITEM_{key}:EVENT_POSTDATES_COLLECTION")
                chronology_valid = False

        for evidence, label in (
            (item.topology, "TOPOLOGY"),
            (item.membership, "MEMBERSHIP"),
        ):
            if (
                evidence is not None
                and evidence.observed_at > snapshot.collected_at
            ):
                reject(
                    f"ITEM_{key}:{label}_POSTDATES_COLLECTION"
                )

                chronology_valid = False

        if (
            result.state is TelemetryCorrelationState.CURRENT_REFERENCE
            and chronology_valid
        ):
            consistent += 1

    if _duplicates(
        event.event_id for event in normalized_events
    ):
        conflict("DUPLICATE_OBSERVED_EVENT_ID")

    if _duplicates(
        (_stream_key(event.source), event.sequence)
        for event in normalized_events
    ):
        conflict("DUPLICATE_OBSERVED_STREAM_SEQUENCE")

    state = next(
        candidate for candidate in _PRECEDENCE
        if candidate in states
    )

    if state is TelemetryInventoryState.CURRENT_REFERENCE:
        reasons.append("SUPPLIED_INVENTORY_REFERENCE_CONSISTENT")

    return TelemetryInventoryAssessment(
        state=state,
        reason_codes=tuple(dict.fromkeys(reasons)),
        expected_records=len(reference.references),
        observed_records=len(snapshot.observations),
        consistent_records=consistent,
        missing_correlations=missing,
        unexpected_correlations=unexpected,
        duplicate_correlations=duplicate_ids,
        item_assessments=tuple(assessments),
    )
