"""Offline Layer 2 recovery evidence and reconciliation.

Descriptive hash-linked journal references only. No durable
journal writes, recovery execution, component mutation,
fencing or operational evidence authentication.
"""

import hashlib
import json

from dataclasses import dataclass, fields, is_dataclass, replace
from datetime import datetime, timedelta, timezone
from enum import Enum, StrEnum

from backend.app.core.component_manager import SecurityComponent

from backend.app.core.layer2_zones import ReferenceDecision

from backend.app.core.layer2_aslfr_contracts import (
    RecoveryPairReference,
)

from backend.app.core.layer2_aslfr_health import (
    MAX_HEALTH_AGE,
)

from backend.app.core.layer2_aslfr_continuity import (
    ContinuityState,
    assess_recovery_continuity,
)


RECONCILIATION_SCHEMA_VERSION = 1
MAX_JOURNAL_RECORDS = 128
GENESIS_DIGEST = "0"*64


class EvidenceStage(StrEnum):
    PAIR = "PAIR"
    HEALTH = "HEALTH"
    OWNERSHIP = "OWNERSHIP"
    FENCING = "FENCING"
    CONTINUITY = "CONTINUITY"


REQUIRED_STAGES = tuple(EvidenceStage)


class ReconciliationState(StrEnum):
    REVIEWABLE_REFERENCE = "REVIEWABLE_REFERENCE"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    STALE = "STALE"
    CONFLICTING = "CONFLICTING"
    REJECTED = "REJECTED"


class _ReferenceOnly:
    __slots__ = ()

    reference_decision = property(
        lambda self: ReferenceDecision.DENY
    )

    human_review_required = property(lambda self: True)
    execution_authorized = property(lambda self: False)
    recovery_authorized = property(lambda self: False)
    automatic_recovery_authorized = property(lambda self: False)
    automatic_failover_authorized = property(lambda self: False)
    durable_journal_write_authorized = property(lambda self: False)
    journal_mutation_authorized = property(lambda self: False)
    component_mutation_authorized = property(lambda self: False)
    standby_promotion_authorized = property(lambda self: False)
    ownership_acquisition_authorized = property(lambda self: False)
    ownership_release_authorized = property(lambda self: False)
    durable_ownership_verified = property(lambda self: False)
    operational_fencing_verified = property(lambda self: False)
    operational_evidence_authenticated = property(lambda self: False)
    live_segmentation_verified = property(lambda self: False)
    operational_reconciliation_established = property(lambda self: False)


def _identity(value):
    if (
        type(value) is not str
        or not 1 <= len(value) <= 256
        or any(not 33 <= ord(char) <= 126 for char in value)
    ):
        raise ValueError("Invalid evidence identity")


def _digest(value):
    if (
        type(value) is not str
        or len(value) != 64
        or any(char not in "0123456789abcdef" for char in value)
    ):
        raise ValueError("Invalid SHA-256 reference")


def _utc(value):
    if (
        type(value) is not datetime
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError("Timezone-aware timestamp required")

    return value.astimezone(timezone.utc)


def _canonical(value):
    if isinstance(value, Enum):
        return {
            "enum": type(value).__module__+"."+type(value).__qualname__,
            "value": _canonical(value.value),
        }

    if type(value) is datetime:
        return {"datetime": _utc(value).isoformat()}

    if type(value) is timedelta:
        return {
            "timedelta_microseconds": (
                value.days*86400*1000000
                +value.seconds*1000000
                +value.microseconds
            ),
        }

    if is_dataclass(value) and not isinstance(value, type):
        return {
            "type": type(value).__module__+"."+type(value).__qualname__,
            "fields": {
                field.name: _canonical(
                    getattr(value, field.name)
                )
                for field in fields(value)
            },
        }

    if type(value) is tuple:
        return {"tuple": [_canonical(item) for item in value]}

    if type(value) is dict:
        if any(type(key) is not str for key in value):
            raise TypeError("Invalid reference mapping key")

        return {
            key: _canonical(item)
            for key, item in sorted(value.items())
        }

    if value is None or type(value) in (str, int, bool):
        return value

    raise TypeError("Unsupported canonical reference value")


def reference_fingerprint(namespace, value):
    """Deterministic descriptive fingerprint, not authentication."""

    _identity(namespace)

    encoded = json.dumps(
        _canonical(value),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")

    return hashlib.sha256(
        b"VYURAX:L2:ASLFR:RECONCILIATION:V1:"
        +namespace.encode("ascii")
        +b"\0"
        +encoded
    ).hexdigest()


@dataclass(frozen=True, slots=True)
class RecoveryJournalEntry(_ReferenceOnly):
    record_id: str
    operation_id: str
    pair: RecoveryPairReference
    stage: EvidenceStage
    sequence: int
    observed_at: datetime
    evidence_sha256: str
    previous_entry_sha256: str

    def __post_init__(self):
        _identity(self.record_id)
        _identity(self.operation_id)
        _digest(self.evidence_sha256)
        _digest(self.previous_entry_sha256)

        if type(self.pair) is not RecoveryPairReference:
            raise TypeError("Invalid recovery pair")

        if type(self.stage) is not EvidenceStage:
            raise TypeError("Invalid evidence stage")

        if (
            type(self.sequence) is not int
            or not 1 <= self.sequence <= MAX_JOURNAL_RECORDS
        ):
            raise ValueError("Invalid journal sequence")

        object.__setattr__(
            self, "observed_at", _utc(self.observed_at)
        )

    @property
    def entry_sha256(self):
        return reference_fingerprint(
            "JOURNAL_ENTRY", self
        )


@dataclass(frozen=True, slots=True)
class RecoveryJournalReference(_ReferenceOnly):
    operation_id: str
    pair: RecoveryPairReference
    observer_id: str
    observed_at: datetime
    entries: tuple[RecoveryJournalEntry, ...]

    def __post_init__(self):
        _identity(self.operation_id)
        _identity(self.observer_id)

        if type(self.pair) is not RecoveryPairReference:
            raise TypeError("Invalid recovery pair")

        object.__setattr__(
            self, "observed_at", _utc(self.observed_at)
        )

        if (
            type(self.entries) is not tuple
            or len(self.entries) > MAX_JOURNAL_RECORDS
        ):
            raise ValueError("Invalid journal inventory")

        for entry in self.entries:
            if type(entry) is not RecoveryJournalEntry:
                raise TypeError("Invalid journal entry")

    @property
    def journal_sha256(self):
        return reference_fingerprint(
            "JOURNAL_REFERENCE", self
        )


@dataclass(frozen=True, slots=True)
class ReconciliationAssessment(_ReferenceOnly):
    state: ReconciliationState
    operation_id: str
    reason_codes: tuple[str, ...]
    pair: RecoveryPairReference | None = None
    journal_sha256: str | None = None

    @property
    def reviewable(self):
        return (
            self.state is ReconciliationState.REVIEWABLE_REFERENCE
            and self.pair is not None
            and self.journal_sha256 is not None
        )


def stage_fingerprints(
    *,
    operation_id,
    pair_reference,
    active_health,
    standby_health,
    ownership,
    fencing,
    continuity,
):
    """Bind each stage to the exact recovery operation and pair."""

    _identity(operation_id)

    if type(pair_reference) is not RecoveryPairReference:
        raise TypeError("Invalid recovery pair")

    values = {
        EvidenceStage.PAIR: pair_reference,
        EvidenceStage.HEALTH: (
            active_health, standby_health,
        ),
        EvidenceStage.OWNERSHIP: ownership,
        EvidenceStage.FENCING: fencing,
        EvidenceStage.CONTINUITY: continuity,
    }

    return {
        stage: reference_fingerprint(
            stage.value,
            (
                operation_id,
                pair_reference,
                values[stage],
            ),
        )
        for stage in REQUIRED_STAGES
    }


def assess_recovery_reconciliation(
    active,
    standby,
    *,
    operation_id,
    pair_reference,
    active_health,
    standby_health,
    expected_active_health,
    expected_standby_health,
    ownership,
    expected_ownership,
    fencing,
    expected_fencing,
    expected_ownership_observer,
    expected_fencing_observer,
    continuity,
    expected_continuity,
    expected_continuity_observer,
    journal,
    expected_journal,
    expected_journal_observer,
    evaluated_at,
    maximum_age,
):
    """Recompute recovery continuity and reconcile journal references."""

    _identity(operation_id)
    _identity(expected_journal_observer)

    evaluated_at = _utc(evaluated_at)

    if (
        type(maximum_age) is not timedelta
        or not timedelta(0) < maximum_age <= MAX_HEALTH_AGE
    ):
        raise ValueError("Invalid evidence freshness threshold")

    if (
        type(active) is not SecurityComponent
        or type(standby) is not SecurityComponent
    ):
        raise TypeError("Invalid component snapshots")

    active = replace(active)
    standby = replace(standby)

    recovery = assess_recovery_continuity(
        active,
        standby,
        operation_id=operation_id,
        pair_reference=pair_reference,
        active_health=active_health,
        standby_health=standby_health,
        expected_active_health=expected_active_health,
        expected_standby_health=expected_standby_health,
        ownership=ownership,
        expected_ownership=expected_ownership,
        fencing=fencing,
        expected_fencing=expected_fencing,
        expected_ownership_observer=expected_ownership_observer,
        expected_fencing_observer=expected_fencing_observer,
        continuity=continuity,
        expected_continuity=expected_continuity,
        expected_continuity_observer=expected_continuity_observer,
        evaluated_at=evaluated_at,
        maximum_age=maximum_age,
    )

    rejected = []
    conflicting = []
    stale = []
    insufficient = []

    buckets = {
        "REJECTED": rejected,
        "CONFLICTING": conflicting,
        "STALE": stale,
        "INSUFFICIENT_EVIDENCE": insufficient,
    }

    if recovery.state is not ContinuityState.REVIEWABLE_REFERENCE:
        buckets[recovery.state.value].extend(
            "RECOVERY:"+reason
            for reason in recovery.reason_codes
        )

    if expected_journal_observer in {
        expected_ownership_observer,
        expected_fencing_observer,
        expected_continuity_observer,
    }:
        rejected.append("JOURNAL_OBSERVER_COLLISION")

    if type(expected_journal) is not RecoveryJournalReference:
        raise TypeError("Invalid expected journal")

    if journal is None:
        insufficient.append("JOURNAL_MISSING")
        references = (("EXPECTED", expected_journal),)

    else:
        if type(journal) is not RecoveryJournalReference:
            raise TypeError("Invalid supplied journal")

        if journal != expected_journal:
            conflicting.append("JOURNAL_REFERENCE_MISMATCH")

        references = (
            ("SUPPLIED", journal),
            ("EXPECTED", expected_journal),
        )

    current_fingerprints = stage_fingerprints(
        operation_id=operation_id,
        pair_reference=pair_reference,
        active_health=active_health,
        standby_health=standby_health,
        ownership=ownership,
        fencing=fencing,
        continuity=continuity,
    )

    expected_fingerprints = stage_fingerprints(
        operation_id=operation_id,
        pair_reference=pair_reference,
        active_health=expected_active_health,
        standby_health=expected_standby_health,
        ownership=expected_ownership,
        fencing=expected_fencing,
        continuity=expected_continuity,
    )

    if current_fingerprints != expected_fingerprints:
        conflicting.append("RECOVERY_STAGE_FINGERPRINT_MISMATCH")

    for label, current in references:
        fingerprints = (
            current_fingerprints
            if label == "SUPPLIED"
            else expected_fingerprints
        )

        if current.operation_id != operation_id:
            conflicting.append(label+"_OPERATION_MISMATCH")

        if current.pair != pair_reference:
            conflicting.append(label+"_PAIR_MISMATCH")

        if current.observer_id != expected_journal_observer:
            conflicting.append(label+"_OBSERVER_MISMATCH")

        if current.observed_at > evaluated_at:
            rejected.append(label+"_FUTURE_JOURNAL")

        elif evaluated_at-current.observed_at >= maximum_age:
            stale.append(label+"_STALE_JOURNAL")

        record_ids = set()
        entry_digests = set()
        evidence_digests = set()
        stages = set()

        previous_digest = GENESIS_DIGEST
        previous_timestamp = None

        for index, entry in enumerate(current.entries, 1):
            prefix = label+":"+str(index)

            if entry.record_id in record_ids:
                conflicting.append(prefix+"_DUPLICATE_RECORD_ID")

            if entry.entry_sha256 in entry_digests:
                conflicting.append(prefix+"_REPLAYED_ENTRY")

            if entry.evidence_sha256 in evidence_digests:
                conflicting.append(prefix+"_REPLAYED_EVIDENCE")

            if entry.stage in stages:
                conflicting.append(prefix+"_DUPLICATE_STAGE")

            record_ids.add(entry.record_id)
            entry_digests.add(entry.entry_sha256)
            evidence_digests.add(entry.evidence_sha256)
            stages.add(entry.stage)

            if entry.operation_id != operation_id:
                conflicting.append(prefix+"_OPERATION_MISMATCH")

            if entry.pair != pair_reference:
                conflicting.append(prefix+"_PAIR_MISMATCH")

            if entry.sequence != index:
                conflicting.append(prefix+"_SEQUENCE_MISMATCH")

            if (
                index > len(REQUIRED_STAGES)
                or entry.stage is not REQUIRED_STAGES[index-1]
            ):
                conflicting.append(prefix+"_STAGE_ORDER_MISMATCH")

            if entry.previous_entry_sha256 != previous_digest:
                conflicting.append(prefix+"_HASH_CHAIN_MISMATCH")

            if (
                entry.evidence_sha256
                != fingerprints[entry.stage]
            ):
                conflicting.append(prefix+"_EVIDENCE_BINDING_MISMATCH")

            if entry.observed_at > evaluated_at:
                rejected.append(prefix+"_FUTURE_ENTRY")

            elif entry.observed_at > current.observed_at:
                rejected.append(prefix+"_POSTDATES_JOURNAL")

            elif evaluated_at-entry.observed_at >= maximum_age:
                stale.append(prefix+"_STALE_ENTRY")

            if (
                previous_timestamp is not None
                and entry.observed_at < previous_timestamp
            ):
                conflicting.append(prefix+"_TIMESTAMP_REGRESSION")

            previous_timestamp = entry.observed_at
            previous_digest = entry.entry_sha256

        for stage in REQUIRED_STAGES:
            if stage not in stages:
                insufficient.append(
                    label+"_MISSING_STAGE:"+stage.value
                )

    if rejected:
        state = ReconciliationState.REJECTED
    elif conflicting:
        state = ReconciliationState.CONFLICTING
    elif stale:
        state = ReconciliationState.STALE
    elif insufficient:
        state = ReconciliationState.INSUFFICIENT_EVIDENCE
    else:
        return ReconciliationAssessment(
            ReconciliationState.REVIEWABLE_REFERENCE,
            operation_id,
            ("RECOVERY_JOURNAL_REFERENCE_REVIEWABLE",),
            pair_reference,
            journal.journal_sha256,
        )

    return ReconciliationAssessment(
        state,
        operation_id,
        tuple(dict.fromkeys(
            rejected+conflicting+stale+insufficient
        )),
    )
