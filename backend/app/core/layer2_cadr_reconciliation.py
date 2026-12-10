"""Offline Layer 2 CADR evidence reconciliation.

Evidence references are descriptive, not authenticated operational
records. No strategy activation, durable journal writes, rollback,
network mutation or execution authority.
"""

import hashlib
import json

from dataclasses import dataclass, fields, is_dataclass, replace
from datetime import datetime, timedelta, timezone
from enum import StrEnum, Enum

from backend.app.core.component_manager import SecurityComponent

from backend.app.core.layer2_zones import ReferenceDecision
from backend.app.core.layer2_aslfr_health import MAX_HEALTH_AGE

from backend.app.core.layer2_cadr_contracts import (
    Layer2RotationReference,
    MAX_GENERATION,
)

from backend.app.core.layer2_cadr_continuity import (
    RotationContinuityState,
    assess_rotation_continuity,
)


CADR_RECONCILIATION_VERSION = 1
GENESIS_SHA256 = "0"*64


class RotationEvidenceStage(StrEnum):
    COMPATIBILITY = "COMPATIBILITY"
    ELIGIBILITY = "ELIGIBILITY"
    OWNERSHIP = "OWNERSHIP"
    CONTINUITY = "CONTINUITY"
    RECONCILIATION = "RECONCILIATION"


STAGES = tuple(RotationEvidenceStage)


class RotationReconciliationState(StrEnum):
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
    rotation_authorized = property(lambda self: False)
    automatic_rotation_authorized = property(lambda self: False)
    strategy_mutation_authorized = property(lambda self: False)
    configuration_mutation_authorized = property(lambda self: False)
    component_mutation_authorized = property(lambda self: False)
    network_mutation_authorized = property(lambda self: False)
    firewall_modification_authorized = property(lambda self: False)
    routing_modification_authorized = property(lambda self: False)
    communication_authorized = property(lambda self: False)
    ownership_acquisition_authorized = property(lambda self: False)
    ownership_release_authorized = property(lambda self: False)
    rollback_execution_authorized = property(lambda self: False)
    durable_journal_write_authorized = property(lambda self: False)
    journal_mutation_authorized = property(lambda self: False)
    durable_ownership_verified = property(lambda self: False)
    durable_revision_verified = property(lambda self: False)
    operational_evidence_authenticated = property(lambda self: False)
    operational_reconciliation_established = property(lambda self: False)
    operational_continuity_established = property(lambda self: False)
    operational_coordination_established = property(lambda self: False)
    operational_eligibility_established = property(lambda self: False)
    operational_rotation_completed = property(lambda self: False)
    live_configuration_verified = property(lambda self: False)
    live_segmentation_verified = property(lambda self: False)
    live_topology_verified = property(lambda self: False)
    live_policy_verified = property(lambda self: False)


def _identity(value):
    if (
        type(value) is not str
        or not 1 <= len(value) <= 256
        or any(not 33 <= ord(char) <= 126 for char in value)
    ):
        raise ValueError("Invalid reference identity")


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
            "enum": type(value).__qualname__,
            "value": _canonical(value.value),
        }

    if isinstance(value, datetime):
        return {"datetime": _utc(value).isoformat()}

    if isinstance(value, timedelta):
        return {
            "duration_microseconds":
                value.days*86400000000
                +value.seconds*1000000
                +value.microseconds,
        }

    if is_dataclass(value) and not isinstance(value, type):
        return {
            "model": (
                type(value).__module__
                +"."+type(value).__qualname__
            ),
            "fields": [
                [field.name, _canonical(getattr(value, field.name))]
                for field in fields(value)
            ],
        }

    if type(value) is tuple:
        return {"tuple": [_canonical(item) for item in value]}

    if type(value) in (str, int, bool) or value is None:
        return value

    raise TypeError("Unsupported evidence reference type")


def rotation_reference_fingerprint(domain, *references):
    _identity(domain)

    encoded = json.dumps(
        {
            "schema": CADR_RECONCILIATION_VERSION,
            "domain": domain,
            "references": _canonical(references),
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")

    return hashlib.sha256(encoded).hexdigest()


@dataclass(frozen=True, slots=True)
class RotationEvidenceEntry(_ReferenceOnly):
    rotation: Layer2RotationReference
    stage: RotationEvidenceStage
    sequence: int
    observer_id: str
    observed_at: datetime
    evidence_sha256: str
    previous_entry_sha256: str

    def __post_init__(self):
        if type(self.rotation) is not Layer2RotationReference:
            raise TypeError("Invalid rotation reference")

        if type(self.stage) is not RotationEvidenceStage:
            raise TypeError("Invalid evidence stage")

        if (
            type(self.sequence) is not int
            or not 1 <= self.sequence <= len(STAGES)
        ):
            raise ValueError("Invalid evidence sequence")

        _identity(self.observer_id)
        _digest(self.evidence_sha256)
        _digest(self.previous_entry_sha256)

        object.__setattr__(
            self, "observed_at", _utc(self.observed_at)
        )

    @property
    def entry_sha256(self):
        return rotation_reference_fingerprint(
            "CADR_EVIDENCE_ENTRY", self
        )


@dataclass(frozen=True, slots=True)
class RotationJournalReference(_ReferenceOnly):
    rotation: Layer2RotationReference
    observer_id: str
    observed_at: datetime
    entries: tuple[RotationEvidenceEntry, ...]
    original_strategy_generation: int
    proposed_strategy_generation: int
    original_configuration_sha256: str
    proposed_configuration_sha256: str
    rollback_configuration_sha256: str
    history_complete: bool | None
    original_revision_preserved: bool | None
    rollback_reference_consistent: bool | None

    def __post_init__(self):
        if type(self.rotation) is not Layer2RotationReference:
            raise TypeError("Invalid rotation reference")

        _identity(self.observer_id)

        object.__setattr__(
            self, "observed_at", _utc(self.observed_at)
        )

        if (
            type(self.entries) is not tuple
            or len(self.entries) > 32
        ):
            raise ValueError("Invalid journal inventory")

        if any(
            type(entry) is not RotationEvidenceEntry
            for entry in self.entries
        ):
            raise TypeError("Invalid journal entry")

        for name in (
            "original_strategy_generation",
            "proposed_strategy_generation",
        ):
            value = getattr(self, name)

            if (
                type(value) is not int
                or not 1 <= value <= MAX_GENERATION
            ):
                raise ValueError("Invalid strategy generation")

        for name in (
            "original_configuration_sha256",
            "proposed_configuration_sha256",
            "rollback_configuration_sha256",
        ):
            _digest(getattr(self, name))

        for name in (
            "history_complete",
            "original_revision_preserved",
            "rollback_reference_consistent",
        ):
            value = getattr(self, name)

            if value is not None and type(value) is not bool:
                raise TypeError("Invalid journal assertion")

    @property
    def journal_sha256(self):
        return rotation_reference_fingerprint(
            "CADR_JOURNAL_REFERENCE", self
        )


@dataclass(frozen=True, slots=True)
class RotationReconciliationAssessment(_ReferenceOnly):
    state: RotationReconciliationState
    reason_codes: tuple[str, ...]
    operation_id: str
    reference: Layer2RotationReference | None = None
    journal_sha256: str | None = None

    @property
    def reviewable(self):
        return (
            self.state is
                RotationReconciliationState.REVIEWABLE_REFERENCE
            and self.reference is not None
            and self.journal_sha256 is not None
        )


def expected_stage_evidence(
    *,
    reference,
    expected_component_health,
    expected_readiness,
    expected_timing,
    expected_ownership,
    expected_coordination,
    expected_continuity,
):
    """Bind each stage to its expected immutable references."""

    return {
        RotationEvidenceStage.COMPATIBILITY:
            rotation_reference_fingerprint(
                "CADR_COMPATIBILITY", reference,
            ),

        RotationEvidenceStage.ELIGIBILITY:
            rotation_reference_fingerprint(
                "CADR_ELIGIBILITY",
                reference,
                expected_component_health,
                expected_readiness,
                expected_timing,
            ),

        RotationEvidenceStage.OWNERSHIP:
            rotation_reference_fingerprint(
                "CADR_OWNERSHIP",
                reference,
                expected_ownership,
                expected_coordination,
            ),

        RotationEvidenceStage.CONTINUITY:
            rotation_reference_fingerprint(
                "CADR_CONTINUITY",
                reference,
                expected_continuity,
            ),

        RotationEvidenceStage.RECONCILIATION:
            rotation_reference_fingerprint(
                "CADR_RECONCILIATION",
                reference,
                expected_component_health,
                expected_readiness,
                expected_timing,
                expected_ownership,
                expected_coordination,
                expected_continuity,
            ),
    }


def assess_rotation_reconciliation(
    current,
    target,
    component,
    *,
    operation_id,
    reference,
    expected_revision,
    expected_target_configuration_sha256,
    component_health,
    expected_component_health,
    readiness,
    expected_readiness,
    timing,
    expected_timing,
    expected_readiness_observer,
    expected_timing_observer,
    ownership,
    expected_ownership,
    coordination,
    expected_coordination,
    expected_ownership_observer,
    expected_coordination_observer,
    continuity,
    expected_continuity,
    expected_continuity_observer,
    journal,
    expected_journal,
    expected_journal_observer,
    evaluated_at,
    maximum_age,
):
    _identity(expected_journal_observer)
    evaluated_at = _utc(evaluated_at)

    if (
        type(maximum_age) is not timedelta
        or not timedelta(0) < maximum_age <= MAX_HEALTH_AGE
    ):
        raise ValueError("Invalid evidence age")

    if type(component) is not SecurityComponent:
        raise TypeError("Invalid component snapshot")

    component = replace(component)

    prior = assess_rotation_continuity(
        current,
        target,
        component,
        operation_id=operation_id,
        reference=reference,
        expected_revision=expected_revision,
        expected_target_configuration_sha256=
            expected_target_configuration_sha256,
        component_health=component_health,
        expected_component_health=expected_component_health,
        readiness=readiness,
        expected_readiness=expected_readiness,
        timing=timing,
        expected_timing=expected_timing,
        expected_readiness_observer=expected_readiness_observer,
        expected_timing_observer=expected_timing_observer,
        ownership=ownership,
        expected_ownership=expected_ownership,
        coordination=coordination,
        expected_coordination=expected_coordination,
        expected_ownership_observer=expected_ownership_observer,
        expected_coordination_observer=expected_coordination_observer,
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

    if (
        prior.state
        is not RotationContinuityState.REVIEWABLE_REFERENCE
    ):
        buckets[prior.state.value].extend(
            "CONTINUITY:"+reason
            for reason in prior.reason_codes
        )

    observer_ids = (
        expected_readiness_observer,
        expected_timing_observer,
        expected_ownership_observer,
        expected_coordination_observer,
        expected_continuity_observer,
        expected_journal_observer,
    )

    if len(set(observer_ids)) != len(observer_ids):
        rejected.append("JOURNAL_OBSERVER_COLLISION")

    if type(expected_journal) is not RotationJournalReference:
        raise TypeError("Invalid expected journal")

    if journal is None:
        insufficient.append("JOURNAL_REFERENCE_MISSING")
        journals = (("EXPECTED", expected_journal),)

    else:
        if type(journal) is not RotationJournalReference:
            raise TypeError("Invalid supplied journal")

        if journal != expected_journal:
            conflicting.append("JOURNAL_REFERENCE_MISMATCH")

        journals = (
            ("SUPPLIED", journal),
            ("EXPECTED", expected_journal),
        )

    evidence = expected_stage_evidence(
        reference=reference,
        expected_component_health=expected_component_health,
        expected_readiness=expected_readiness,
        expected_timing=expected_timing,
        expected_ownership=expected_ownership,
        expected_coordination=expected_coordination,
        expected_continuity=expected_continuity,
    )

    stage_observers = {
        RotationEvidenceStage.COMPATIBILITY:
            expected_readiness_observer,
        RotationEvidenceStage.ELIGIBILITY:
            expected_timing_observer,
        RotationEvidenceStage.OWNERSHIP:
            expected_coordination_observer,
        RotationEvidenceStage.CONTINUITY:
            expected_continuity_observer,
        RotationEvidenceStage.RECONCILIATION:
            expected_journal_observer,
    }

    health_stamps = tuple(
        item.observed_at
        for item in expected_component_health.observations
    )

    eligibility_stamp = max((
        expected_revision.updated_at,
        expected_readiness.observed_at,
        expected_timing.observed_at,
        *health_stamps,
    ))

    ownership_stamp = max(
        eligibility_stamp,
        expected_ownership.observed_at,
        expected_coordination.observed_at,
    )

    continuity_stamp = max(
        ownership_stamp,
        expected_continuity.observed_at,
    )

    earliest_stage = {
        RotationEvidenceStage.COMPATIBILITY:
            expected_revision.updated_at,
        RotationEvidenceStage.ELIGIBILITY:
            eligibility_stamp,
        RotationEvidenceStage.OWNERSHIP:
            ownership_stamp,
        RotationEvidenceStage.CONTINUITY:
            continuity_stamp,
        RotationEvidenceStage.RECONCILIATION:
            continuity_stamp,
    }

    def freshness(label, timestamp):
        if timestamp > evaluated_at:
            rejected.append(label+"_FUTURE")

        elif evaluated_at-timestamp >= maximum_age:
            stale.append(label+"_STALE")

    for label, item in journals:
        freshness(label+"_JOURNAL", item.observed_at)

        if (
            item.rotation != reference
            and reference is not None
        ):
            conflicting.append(label+"_ROTATION_MISMATCH")

        if (
            item.rotation.operation_id != operation_id
            or item.rotation.revision != expected_revision
            or item.rotation.component.component_id
                != component.component_id
            or item.rotation.component.generation
                != component.component_generation
        ):
            conflicting.append(label+"_ROTATION_IDENTITY_MISMATCH")

        if item.observer_id != expected_journal_observer:
            conflicting.append(label+"_OBSERVER_MISMATCH")

        generation = expected_revision.strategy_generation

        if (
            item.original_strategy_generation != generation
            or item.proposed_strategy_generation != generation+1
        ):
            conflicting.append(label+"_GENERATION_MISMATCH")

        for actual, expected, reason in (
            (
                item.original_configuration_sha256,
                expected_revision.configuration_sha256,
                "ORIGINAL_CONFIGURATION_MISMATCH",
            ),
            (
                item.proposed_configuration_sha256,
                expected_target_configuration_sha256,
                "PROPOSED_CONFIGURATION_MISMATCH",
            ),
            (
                item.rollback_configuration_sha256,
                expected_revision.configuration_sha256,
                "ROLLBACK_CONFIGURATION_MISMATCH",
            ),
        ):
            if actual != expected:
                conflicting.append(label+"_"+reason)

        for name in (
            "history_complete",
            "original_revision_preserved",
            "rollback_reference_consistent",
        ):
            value = getattr(item, name)

            if value is False:
                rejected.append(label+"_"+name.upper()+"_FALSE")

            elif value is None:
                insufficient.append(
                    label+"_"+name.upper()+"_UNKNOWN"
                )

        stage_counts = {}

        for entry in item.entries:
            stage_counts[entry.stage] = (
                stage_counts.get(entry.stage, 0)+1
            )

        for stage in STAGES:
            count = stage_counts.get(stage, 0)

            if count == 0:
                insufficient.append(
                    label+"_MISSING_STAGE:"+stage.value
                )

            elif count > 1:
                conflicting.append(
                    label+"_DUPLICATE_STAGE:"+stage.value
                )

        previous_hash = GENESIS_SHA256
        previous_time = None
        previous_sequence = 0

        for entry in item.entries:
            prefix = label+":"+entry.stage.value

            freshness(prefix, entry.observed_at)

            if entry.rotation != item.rotation:
                conflicting.append(prefix+"_ROTATION_MISMATCH")

            if entry.observer_id != stage_observers[entry.stage]:
                conflicting.append(prefix+"_OBSERVER_MISMATCH")

            if entry.evidence_sha256 != evidence[entry.stage]:
                conflicting.append(prefix+"_EVIDENCE_MISMATCH")

            if entry.sequence != STAGES.index(entry.stage)+1:
                conflicting.append(prefix+"_SEQUENCE_MISMATCH")

            if entry.sequence <= previous_sequence:
                conflicting.append(prefix+"_SEQUENCE_ORDER")

            if entry.previous_entry_sha256 != previous_hash:
                conflicting.append(prefix+"_CHAIN_MISMATCH")

            if (
                previous_time is not None
                and entry.observed_at < previous_time
            ):
                rejected.append(prefix+"_CHRONOLOGY_REVERSED")

            if entry.observed_at < earliest_stage[entry.stage]:
                rejected.append(prefix+"_EVIDENCE_NOT_YET_AVAILABLE")

            if entry.observed_at > item.observed_at:
                rejected.append(prefix+"_POSTDATES_JOURNAL")

            previous_hash = entry.entry_sha256
            previous_time = entry.observed_at
            previous_sequence = entry.sequence

    if rejected:
        state = RotationReconciliationState.REJECTED

    elif conflicting:
        state = RotationReconciliationState.CONFLICTING

    elif stale:
        state = RotationReconciliationState.STALE

    elif insufficient:
        state = RotationReconciliationState.INSUFFICIENT_EVIDENCE

    else:
        return RotationReconciliationAssessment(
            RotationReconciliationState.REVIEWABLE_REFERENCE,
            ("ROTATION_RECONCILIATION_REFERENCE_REVIEWABLE",),
            operation_id,
            reference,
            journal.journal_sha256,
        )

    return RotationReconciliationAssessment(
        state,
        tuple(dict.fromkeys(
            rejected+conflicting+stale+insufficient
        )),
        operation_id,
    )
