"""Offline Layer 2 ASLFR ownership and fencing references.

These contracts evaluate supplied evidence only. They do not
acquire durable claims, execute fencing, mutate components,
authenticate observations or authorize recovery.
"""

from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from enum import StrEnum

from backend.app.core.layer2_zones import ReferenceDecision

from backend.app.core.component_manager import SecurityComponent

from backend.app.core.layer2_aslfr_contracts import (
    RecoveryPairReference,
    RecoveryComponentReference,
)

from backend.app.core.layer2_aslfr_health import (
    EligibilityState,
    MAX_HEALTH_AGE,
    assess_recovery_eligibility,
)


OWNERSHIP_SCHEMA_VERSION = 1
MAX_REFERENCE_CLAIMS = 128


class OperationKind(StrEnum):
    ASLFR = "ASLFR"
    CADR = "CADR"
    ACRR = "ACRR"


class OwnershipState(StrEnum):
    REVIEWABLE_REFERENCE = "REVIEWABLE_REFERENCE"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    CONFLICTING = "CONFLICTING"
    STALE = "STALE"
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
    ownership_acquisition_authorized = property(lambda self: False)
    ownership_release_authorized = property(lambda self: False)
    durable_ownership_verified = property(lambda self: False)
    operational_fencing_verified = property(lambda self: False)
    fencing_authorized = property(lambda self: False)
    component_mutation_authorized = property(lambda self: False)
    standby_promotion_authorized = property(lambda self: False)
    operational_evidence_authenticated = property(lambda self: False)
    operational_eligibility_established = property(lambda self: False)
    live_segmentation_verified = property(lambda self: False)


def _identity(value):
    if (
        type(value) is not str
        or not 1 <= len(value) <= 256
        or any(not 33 <= ord(char) <= 126 for char in value)
    ):
        raise ValueError("Invalid operation or observer identity")


def _digest(value):
    if (
        type(value) is not str
        or len(value) != 64
        or any(char not in "0123456789abcdef" for char in value)
    ):
        raise ValueError("Invalid SHA-256 evidence reference")


def _utc(value):
    if (
        type(value) is not datetime
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError("Timezone-aware timestamp required")

    return value.astimezone(timezone.utc)


@dataclass(frozen=True, slots=True)
class OperationClaimReference(_ReferenceOnly):
    operation_id: str
    operation_kind: OperationKind
    components: tuple[RecoveryComponentReference, ...]

    def __post_init__(self):
        _identity(self.operation_id)

        if type(self.operation_kind) is not OperationKind:
            raise TypeError("Invalid operation kind")

        if (
            type(self.components) is not tuple
            or not 1 <= len(self.components) <= 4
        ):
            raise ValueError("Invalid component inventory")

        identities = set()

        for item in self.components:
            if type(item) is not RecoveryComponentReference:
                raise TypeError("Invalid component reference")

            if item.component_id in identities:
                raise ValueError("Duplicate component identity")

            identities.add(item.component_id)

        object.__setattr__(
            self,
            "components",
            tuple(sorted(
                self.components,
                key=lambda item: item.component_id,
            )),
        )


@dataclass(frozen=True, slots=True)
class OwnershipInventoryReference(_ReferenceOnly):
    observer_id: str
    observed_at: datetime
    evidence_sha256: str
    claims: tuple[OperationClaimReference, ...]

    def __post_init__(self):
        _identity(self.observer_id)
        _digest(self.evidence_sha256)

        object.__setattr__(
            self, "observed_at", _utc(self.observed_at)
        )

        if (
            type(self.claims) is not tuple
            or len(self.claims) > MAX_REFERENCE_CLAIMS
        ):
            raise ValueError("Invalid ownership inventory")

        identities = set()

        for claim in self.claims:
            if type(claim) is not OperationClaimReference:
                raise TypeError("Invalid operation claim")

            if claim.operation_id in identities:
                raise ValueError("Duplicate operation identity")

            identities.add(claim.operation_id)

        object.__setattr__(
            self,
            "claims",
            tuple(sorted(
                self.claims,
                key=lambda item: item.operation_id,
            )),
        )


@dataclass(frozen=True, slots=True)
class FencingEvidenceReference(_ReferenceOnly):
    operation_id: str
    pair: RecoveryPairReference
    observer_id: str
    observed_at: datetime
    evidence_sha256: str
    active_participation_excluded: bool | None
    generation_fence_consistent: bool | None
    standby_assignment_consistent: bool | None
    replacement_configuration_consistent: bool | None

    def __post_init__(self):
        _identity(self.operation_id)
        _identity(self.observer_id)
        _digest(self.evidence_sha256)

        if type(self.pair) is not RecoveryPairReference:
            raise TypeError("Invalid recovery pair reference")

        object.__setattr__(
            self, "observed_at", _utc(self.observed_at)
        )

        for name in (
            "active_participation_excluded",
            "generation_fence_consistent",
            "standby_assignment_consistent",
            "replacement_configuration_consistent",
        ):
            value = getattr(self, name)

            if value is not None and type(value) is not bool:
                raise TypeError("Invalid fencing assertion")


@dataclass(frozen=True, slots=True)
class OwnershipAssessment(_ReferenceOnly):
    state: OwnershipState
    reason_codes: tuple[str, ...]
    operation_id: str
    pair: RecoveryPairReference | None = None

    @property
    def reviewable(self):
        return (
            self.state is OwnershipState.REVIEWABLE_REFERENCE
            and self.pair is not None
        )


def assess_replacement_ownership(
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
    evaluated_at,
    maximum_age,
):
    """Evaluate offline references, never acquire or release claims."""

    _identity(operation_id)
    _identity(expected_ownership_observer)
    _identity(expected_fencing_observer)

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

    eligibility = assess_recovery_eligibility(
        active,
        standby,
        pair_reference=pair_reference,
        active_health=active_health,
        standby_health=standby_health,
        expected_active_health=expected_active_health,
        expected_standby_health=expected_standby_health,
        evaluated_at=evaluated_at,
        maximum_age=maximum_age,
    )

    rejected = []
    conflicting = []
    stale = []
    insufficient = []

    if eligibility.state is not EligibilityState.REVIEWABLE_REFERENCE:
        reasons = [
            "HEALTH:"+reason
            for reason in eligibility.reason_codes
        ]

        destination = {
            EligibilityState.REJECTED: rejected,
            EligibilityState.CONFLICTING: conflicting,
            EligibilityState.STALE: stale,
            EligibilityState.INSUFFICIENT_EVIDENCE: insufficient,
        }[eligibility.state]

        destination.extend(reasons)

    if expected_ownership_observer == expected_fencing_observer:
        rejected.append("OBSERVER_ID_COLLISION")

    for label, supplied, expected, expected_type, observer in (
        (
            "OWNERSHIP", ownership, expected_ownership,
            OwnershipInventoryReference,
            expected_ownership_observer,
        ),
        (
            "FENCING", fencing, expected_fencing,
            FencingEvidenceReference,
            expected_fencing_observer,
        ),
    ):
        if type(expected) is not expected_type:
            raise TypeError("Invalid expected evidence reference")

        if supplied is None:
            insufficient.append(label+"_MISSING")
            references = (("EXPECTED", expected),)
        else:
            if type(supplied) is not expected_type:
                raise TypeError("Invalid supplied evidence reference")

            if supplied != expected:
                conflicting.append(label+"_REFERENCE_MISMATCH")

            references = (
                ("SUPPLIED", supplied),
                ("EXPECTED", expected),
            )

        for reference_label, reference in references:
            prefix = label+"_"+reference_label

            if reference.observer_id != observer:
                conflicting.append(prefix+"_OBSERVER_MISMATCH")

            if reference.observed_at > evaluated_at:
                rejected.append(prefix+"_FUTURE")

            elif evaluated_at-reference.observed_at >= maximum_age:
                stale.append(prefix+"_STALE")

            if label == "OWNERSHIP":
                if type(pair_reference) is not RecoveryPairReference:
                    continue

                targets = {
                    pair_reference.active.component_id,
                    pair_reference.standby.component_id,
                }

                current = {
                    item.component_id: item
                    for item in (
                        pair_reference.active,
                        pair_reference.standby,
                    )
                }

                for claim in reference.claims:
                    if claim.operation_id == operation_id:
                        conflicting.append(
                            prefix+"_OPERATION_ID_ALREADY_PRESENT"
                        )

                    for item in claim.components:
                        if item.component_id not in targets:
                            continue

                        conflicting.append(
                            prefix+"_OVERLAPPING_"+claim.operation_kind.value
                        )

                        if item != current[item.component_id]:
                            conflicting.append(
                                prefix+"_CLAIM_GENERATION_OR_SNAPSHOT_MISMATCH"
                            )

            else:
                if reference.operation_id != operation_id:
                    conflicting.append(prefix+"_OPERATION_MISMATCH")

                if reference.pair != pair_reference:
                    conflicting.append(prefix+"_PAIR_BINDING_MISMATCH")

                for field in (
                    "active_participation_excluded",
                    "generation_fence_consistent",
                    "standby_assignment_consistent",
                    "replacement_configuration_consistent",
                ):
                    value = getattr(reference, field)

                    if value is False:
                        rejected.append(prefix+"_"+field.upper()+"_FALSE")

                    elif value is None:
                        insufficient.append(
                            prefix+"_"+field.upper()+"_UNKNOWN"
                        )

    if rejected:
        state = OwnershipState.REJECTED
    elif conflicting:
        state = OwnershipState.CONFLICTING
    elif stale:
        state = OwnershipState.STALE
    elif insufficient:
        state = OwnershipState.INSUFFICIENT_EVIDENCE
    else:
        return OwnershipAssessment(
            OwnershipState.REVIEWABLE_REFERENCE,
            ("OWNERSHIP_AND_REPLACEMENT_REFERENCE_REVIEWABLE",),
            operation_id,
            pair_reference,
        )

    return OwnershipAssessment(
        state,
        tuple(dict.fromkeys(
            rejected+conflicting+stale+insufficient
        )),
        operation_id,
    )
