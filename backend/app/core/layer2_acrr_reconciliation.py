"""Offline Layer 2 ACRR evidence reconciliation.

Evidence consistency does not establish authenticated evidence,
completed remediation, durable journal integrity, quarantine
release permission or restored component trust.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import StrEnum

from backend.app.core.layer2_aslfr_health import MAX_HEALTH_AGE

from backend.app.core.layer2_acrr_contracts import (
    Layer2RemediationReference,
    MAX_GENERATION,
)

from backend.app.core.layer2_acrr_continuity import (
    RemediationContinuityState,
    assess_remediation_continuity,
    _ContinuityReferenceOnly,
)

from backend.app.core.layer2_cadr_reconciliation import (
    rotation_reference_fingerprint,
)


ACRR_RECONCILIATION_VERSION = 1
GENESIS_SHA256 = "0"*64


class RemediationEvidenceStage(StrEnum):
    CONTRACT = "CONTRACT"
    ELIGIBILITY = "ELIGIBILITY"
    OWNERSHIP = "OWNERSHIP"
    CONTINUITY = "CONTINUITY"
    RECONCILIATION = "RECONCILIATION"


STAGES = tuple(RemediationEvidenceStage)

RECONCILIATION_ASSERTIONS = (
    "history_complete",
    "original_evidence_preserved",
    "target_quarantine_retained",
    "target_trust_invalidated",
    "active_component_preserved",
    "trusted_configuration_consistent",
    "rollback_reference_consistent",
    "reintegration_deferred",
    "quarantine_release_deferred",
)


class RemediationReconciliationState(StrEnum):
    REVIEWABLE_REFERENCE = "REVIEWABLE_REFERENCE"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    STALE = "STALE"
    CONFLICTING = "CONFLICTING"
    REJECTED = "REJECTED"


class _ReconciliationReferenceOnly(_ContinuityReferenceOnly):
    __slots__ = ()

    operational_reconciliation_established = property(
        lambda self: False
    )
    durable_journal_verified = property(lambda self: False)
    journal_mutation_authorized = property(lambda self: False)
    operational_evidence_chain_verified = property(lambda self: False)
    remediation_completion_verified = property(lambda self: False)
    trust_restoration_verified = property(lambda self: False)
    quarantine_release_verified = property(lambda self: False)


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


def remediation_reference_fingerprint(domain, *references):
    _identity(domain)

    return rotation_reference_fingerprint(
        "ACRR_V1:"+domain,
        *references,
    )


@dataclass(frozen=True, slots=True)
class RemediationEvidenceEntry(_ReconciliationReferenceOnly):
    remediation: Layer2RemediationReference
    stage: RemediationEvidenceStage
    sequence: int
    observer_id: str
    observed_at: datetime
    evidence_sha256: str
    previous_entry_sha256: str

    def __post_init__(self):
        if type(self.remediation) is not Layer2RemediationReference:
            raise TypeError("Invalid remediation reference")

        if type(self.stage) is not RemediationEvidenceStage:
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
        return remediation_reference_fingerprint(
            "EVIDENCE_ENTRY", self
        )


@dataclass(frozen=True, slots=True)
class RemediationJournalReference(_ReconciliationReferenceOnly):
    remediation: Layer2RemediationReference
    operation_id: str
    observer_id: str
    observed_at: datetime
    entries: tuple[RemediationEvidenceEntry, ...]
    original_target_generation: int
    proposed_target_generation: int
    active_component_generation: int
    strategy_generation: int
    trusted_configuration_sha256: str
    rollback_configuration_sha256: str
    policy_reference_sha256: str
    history_complete: bool | None
    original_evidence_preserved: bool | None
    target_quarantine_retained: bool | None
    target_trust_invalidated: bool | None
    active_component_preserved: bool | None
    trusted_configuration_consistent: bool | None
    rollback_reference_consistent: bool | None
    reintegration_deferred: bool | None
    quarantine_release_deferred: bool | None

    def __post_init__(self):
        if type(self.remediation) is not Layer2RemediationReference:
            raise TypeError("Invalid remediation reference")

        _identity(self.operation_id)
        _identity(self.observer_id)

        object.__setattr__(
            self, "observed_at", _utc(self.observed_at)
        )

        if type(self.entries) is not tuple or len(self.entries) > 32:
            raise ValueError("Invalid journal inventory")

        if any(
            type(entry) is not RemediationEvidenceEntry
            for entry in self.entries
        ):
            raise TypeError("Invalid journal entry")

        for name in (
            "original_target_generation",
            "proposed_target_generation",
            "active_component_generation",
            "strategy_generation",
        ):
            value = getattr(self, name)

            minimum = (
                1 if name in (
                    "proposed_target_generation",
                    "strategy_generation",
                )
                else 0
            )

            if (
                type(value) is not int
                or not minimum <= value <= MAX_GENERATION
            ):
                raise ValueError("Invalid generation reference")

        for name in (
            "trusted_configuration_sha256",
            "rollback_configuration_sha256",
            "policy_reference_sha256",
        ):
            _digest(getattr(self, name))

        for name in RECONCILIATION_ASSERTIONS:
            value = getattr(self, name)

            if value is not None and type(value) is not bool:
                raise TypeError("Invalid journal assertion")

    @property
    def journal_sha256(self):
        return remediation_reference_fingerprint(
            "JOURNAL_REFERENCE", self
        )


@dataclass(frozen=True, slots=True)
class RemediationReconciliationAssessment(
    _ReconciliationReferenceOnly
):
    state: RemediationReconciliationState
    reason_codes: tuple[str, ...]
    operation_id: str
    reference: Layer2RemediationReference | None = None
    journal_sha256: str | None = None

    @property
    def reviewable(self):
        return (
            self.state is
                RemediationReconciliationState.REVIEWABLE_REFERENCE
            and self.reference is not None
            and self.journal_sha256 is not None
        )


def expected_stage_evidence(
    *,
    reference,
    expected_target_health,
    expected_active_health,
    expected_readiness,
    expected_ownership,
    expected_coordination,
    expected_continuity,
):
    """Create domain-separated fingerprints of expected references."""

    return {
        RemediationEvidenceStage.CONTRACT:
            remediation_reference_fingerprint(
                "CONTRACT", reference,
            ),

        RemediationEvidenceStage.ELIGIBILITY:
            remediation_reference_fingerprint(
                "ELIGIBILITY",
                reference,
                expected_target_health,
                expected_active_health,
                expected_readiness,
            ),

        RemediationEvidenceStage.OWNERSHIP:
            remediation_reference_fingerprint(
                "OWNERSHIP",
                reference,
                expected_ownership,
                expected_coordination,
            ),

        RemediationEvidenceStage.CONTINUITY:
            remediation_reference_fingerprint(
                "CONTINUITY",
                reference,
                expected_continuity,
            ),

        RemediationEvidenceStage.RECONCILIATION:
            remediation_reference_fingerprint(
                "RECONCILIATION",
                reference,
                expected_target_health,
                expected_active_health,
                expected_readiness,
                expected_ownership,
                expected_coordination,
                expected_continuity,
            ),
    }


def assess_remediation_reconciliation(
    record,
    target,
    active,
    *,
    journal,
    expected_journal,
    expected_journal_observer,
    **continuity_inputs,
):
    """Reassess ACRR contracts and immutable reconciliation references."""

    _identity(expected_journal_observer)

    prior = assess_remediation_continuity(
        record,
        target,
        active,
        **continuity_inputs,
    )

    evaluated_at = _utc(continuity_inputs["evaluated_at"])
    maximum_age = continuity_inputs["maximum_age"]
    operation_id = continuity_inputs["operation_id"]
    reference = continuity_inputs["reference"]

    if (
        type(maximum_age) is not timedelta
        or not timedelta(0) < maximum_age <= MAX_HEALTH_AGE
    ):
        raise ValueError("Invalid evidence freshness threshold")

    rejected, conflicting, stale, insufficient = [], [], [], []

    buckets = {
        "REJECTED": rejected,
        "CONFLICTING": conflicting,
        "STALE": stale,
        "INSUFFICIENT_EVIDENCE": insufficient,
    }

    if prior.state is not RemediationContinuityState.REVIEWABLE_REFERENCE:
        buckets[prior.state.value].extend(
            "CONTINUITY:"+reason for reason in prior.reason_codes
        )

    health_observers = {
        observation.observer_id
        for name in (
            "target_health",
            "expected_target_health",
            "active_health",
            "expected_active_health",
        )
        if continuity_inputs[name] is not None
        for observation in continuity_inputs[name].observations
    }

    earlier_observers = health_observers | {
        continuity_inputs["expected_readiness_observer"],
        continuity_inputs["expected_ownership_observer"],
        continuity_inputs["expected_coordination_observer"],
        continuity_inputs["expected_continuity_observer"],
    }

    if expected_journal_observer in earlier_observers:
        rejected.append("JOURNAL_OBSERVER_COLLISION")

    if type(expected_journal) is not RemediationJournalReference:
        raise TypeError("Invalid expected journal")

    if journal is None:
        insufficient.append("JOURNAL_REFERENCE_MISSING")
        journals = (("EXPECTED", expected_journal),)

    else:
        if type(journal) is not RemediationJournalReference:
            raise TypeError("Invalid supplied journal")

        if journal != expected_journal:
            conflicting.append("JOURNAL_REFERENCE_MISMATCH")

        journals = (
            ("SUPPLIED", journal),
            ("EXPECTED", expected_journal),
        )

    expected_readiness = continuity_inputs["expected_readiness"]
    expected_ownership = continuity_inputs["expected_ownership"]
    expected_coordination = continuity_inputs["expected_coordination"]
    expected_continuity = continuity_inputs["expected_continuity"]

    # A missing supplied remediation reference remains insufficient.
    # The expected journal is still checked against its own chain.
    evidence_reference = (
        reference
        if reference is not None
        else expected_journal.remediation
    )

    evidence = expected_stage_evidence(
        reference=evidence_reference,
        expected_target_health=
            continuity_inputs["expected_target_health"],
        expected_active_health=
            continuity_inputs["expected_active_health"],
        expected_readiness=expected_readiness,
        expected_ownership=expected_ownership,
        expected_coordination=expected_coordination,
        expected_continuity=expected_continuity,
    )

    stage_observers = {
        RemediationEvidenceStage.CONTRACT:
            continuity_inputs["expected_readiness_observer"],

        RemediationEvidenceStage.ELIGIBILITY:
            continuity_inputs["expected_readiness_observer"],

        RemediationEvidenceStage.OWNERSHIP:
            continuity_inputs["expected_coordination_observer"],

        RemediationEvidenceStage.CONTINUITY:
            continuity_inputs["expected_continuity_observer"],

        RemediationEvidenceStage.RECONCILIATION:
            expected_journal_observer,
    }

    health_stamps = tuple(
        observation.observed_at
        for name in (
            "expected_target_health", "expected_active_health",
        )
        for observation in continuity_inputs[name].observations
    )

    eligibility_stamp = max((
        record.updated_at,
        expected_readiness.observed_at,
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

    earliest = {
        RemediationEvidenceStage.CONTRACT:
            record.updated_at,

        RemediationEvidenceStage.ELIGIBILITY:
            eligibility_stamp,

        RemediationEvidenceStage.OWNERSHIP:
            ownership_stamp,

        RemediationEvidenceStage.CONTINUITY:
            continuity_stamp,

        RemediationEvidenceStage.RECONCILIATION:
            continuity_stamp,
    }

    def freshness(label, stamp):
        if stamp > evaluated_at:
            rejected.append(label+"_FUTURE")

        elif evaluated_at-stamp >= maximum_age:
            stale.append(label+"_STALE")

    for label, item in journals:
        freshness(label+"_JOURNAL", item.observed_at)

        if (
            reference is not None
            and item.remediation != reference
        ):
            conflicting.append(label+"_REMEDIATION_MISMATCH")

        if (
            item.operation_id != operation_id
            or item.remediation.remediation_id != operation_id
            or item.remediation.recovery_id !=
                continuity_inputs["expected_recovery_id"]
            or item.remediation.target.component_id !=
                target.component_id
            or item.remediation.active.component_id !=
                active.component_id
            or item.remediation.target.generation !=
                target.component_generation
            or item.remediation.active.generation !=
                active.component_generation
        ):
            conflicting.append(label+"_IDENTITY_MISMATCH")

        if item.observer_id != expected_journal_observer:
            conflicting.append(label+"_OBSERVER_MISMATCH")

        if item.observed_at < continuity_stamp:
            rejected.append(label+"_PREDATES_CONTINUITY")

        if target.component_generation >= MAX_GENERATION:
            rejected.append(label+"_TARGET_GENERATION_EXHAUSTED")

        for actual, expected, reason in (
            (
                item.original_target_generation,
                target.component_generation,
                "ORIGINAL_TARGET_GENERATION_MISMATCH",
            ),
            (
                item.proposed_target_generation,
                target.component_generation+1,
                "PROPOSED_TARGET_GENERATION_MISMATCH",
            ),
            (
                item.active_component_generation,
                active.component_generation,
                "ACTIVE_GENERATION_MISMATCH",
            ),
            (
                item.strategy_generation,
                continuity_inputs["expected_strategy_generation"],
                "STRATEGY_GENERATION_MISMATCH",
            ),
            (
                item.trusted_configuration_sha256,
                continuity_inputs["expected_configuration_sha256"],
                "TRUSTED_CONFIGURATION_MISMATCH",
            ),
            (
                item.rollback_configuration_sha256,
                continuity_inputs[
                    "expected_rollback_configuration_sha256"
                ],
                "ROLLBACK_CONFIGURATION_MISMATCH",
            ),
            (
                item.policy_reference_sha256,
                continuity_inputs["expected_policy_reference_sha256"],
                "POLICY_REFERENCE_MISMATCH",
            ),
        ):
            if actual != expected:
                conflicting.append(label+"_"+reason)

        for name in RECONCILIATION_ASSERTIONS:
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

            if entry.remediation != item.remediation:
                conflicting.append(prefix+"_REMEDIATION_MISMATCH")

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

            if entry.observed_at < earliest[entry.stage]:
                rejected.append(prefix+"_PREDATES_STAGE_EVIDENCE")

            if entry.observed_at > item.observed_at:
                rejected.append(prefix+"_POSTDATES_JOURNAL")

            previous_hash = entry.entry_sha256
            previous_time = entry.observed_at
            previous_sequence = entry.sequence

    if rejected:
        state = RemediationReconciliationState.REJECTED

    elif conflicting:
        state = RemediationReconciliationState.CONFLICTING

    elif stale:
        state = RemediationReconciliationState.STALE

    elif insufficient:
        state = RemediationReconciliationState.INSUFFICIENT_EVIDENCE

    else:
        return RemediationReconciliationAssessment(
            RemediationReconciliationState.REVIEWABLE_REFERENCE,
            ("REMEDIATION_RECONCILIATION_REFERENCE_REVIEWABLE",),
            operation_id,
            reference,
            journal.journal_sha256,
        )

    return RemediationReconciliationAssessment(
        state,
        tuple(dict.fromkeys(
            rejected+conflicting+stale+insufficient
        )),
        operation_id,
    )
