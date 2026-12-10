"""Offline Layer 2 ASLFR health and eligibility references.

No live health authentication, recovery authorization,
ownership reservation, fencing or component mutation.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import StrEnum

from backend.app.core.layer2_aslfr_contracts import (
    RecoveryComponentReference,
    RecoveryPairReference,
    PairAssessmentState,
    assess_recovery_pair,
)

from backend.app.core.layer2_zones import ReferenceDecision

from backend.app.core.component_manager import ComponentStatus

from backend.app.models.health_models import HealthState


HEALTH_SCHEMA_VERSION = 1
MAX_HEALTH_AGE = timedelta(minutes=5)


class Layer2HealthDomain(StrEnum):
    COMPONENT_AVAILABILITY = "COMPONENT_AVAILABILITY"
    NETWORK_SEGMENTATION = "NETWORK_SEGMENTATION"
    POLICY_ENFORCEMENT = "POLICY_ENFORCEMENT"
    CONFIGURATION_INTEGRITY = "CONFIGURATION_INTEGRITY"
    TELEMETRY_CONTINUITY = "TELEMETRY_CONTINUITY"


class EligibilityState(StrEnum):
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
    component_mutation_authorized = property(lambda self: False)
    standby_promotion_authorized = property(lambda self: False)
    fencing_authorized = property(lambda self: False)
    operational_evidence_authenticated = property(lambda self: False)
    operational_eligibility_established = property(lambda self: False)
    durable_ownership_verified = property(lambda self: False)
    compromise_confirmed = property(lambda self: False)
    live_segmentation_verified = property(lambda self: False)


def _utc(value):
    if (
        type(value) is not datetime
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError("Timezone-aware timestamp required")

    return value.astimezone(timezone.utc)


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
        raise ValueError("Invalid SHA-256 evidence reference")


@dataclass(frozen=True, slots=True)
class Layer2HealthObservation(_ReferenceOnly):
    component: RecoveryComponentReference
    domain: Layer2HealthDomain
    state: HealthState
    observer_id: str
    observed_at: datetime
    evidence_sha256: str

    def __post_init__(self):
        if type(self.component) is not RecoveryComponentReference:
            raise TypeError("Invalid component reference")

        if type(self.domain) is not Layer2HealthDomain:
            raise TypeError("Invalid health domain")

        if (
            type(self.state) is not HealthState
            or self.state is HealthState.STALE
        ):
            raise ValueError("Invalid recorded health state")

        _identity(self.observer_id)
        _digest(self.evidence_sha256)

        object.__setattr__(
            self, "observed_at", _utc(self.observed_at)
        )


@dataclass(frozen=True, slots=True)
class Layer2HealthReference(_ReferenceOnly):
    component: RecoveryComponentReference
    observations: tuple[Layer2HealthObservation, ...]

    def __post_init__(self):
        if type(self.component) is not RecoveryComponentReference:
            raise TypeError("Invalid component reference")

        if (
            type(self.observations) is not tuple
            or len(self.observations) > len(Layer2HealthDomain)
        ):
            raise ValueError("Invalid observation inventory")

        domains = set()

        for item in self.observations:
            if type(item) is not Layer2HealthObservation:
                raise TypeError("Invalid health observation")

            if item.component != self.component:
                raise ValueError("Component binding mismatch")

            if item.domain in domains:
                raise ValueError("Duplicate health domain")

            domains.add(item.domain)

        object.__setattr__(
            self,
            "observations",
            tuple(sorted(
                self.observations,
                key=lambda item: item.domain.value,
            )),
        )


@dataclass(frozen=True, slots=True)
class EligibilityAssessment(_ReferenceOnly):
    state: EligibilityState
    reason_codes: tuple[str, ...]
    pair: RecoveryPairReference | None = None

    @property
    def reviewable(self):
        return (
            self.state is EligibilityState.REVIEWABLE_REFERENCE
            and self.pair is not None
        )


def assess_recovery_eligibility(
    active,
    standby,
    *,
    pair_reference,
    active_health,
    standby_health,
    expected_active_health,
    expected_standby_health,
    evaluated_at,
    maximum_age,
):
    """Assess supplied references, never operational eligibility."""

    evaluated_at = _utc(evaluated_at)

    if (
        type(maximum_age) is not timedelta
        or not timedelta(0) < maximum_age <= MAX_HEALTH_AGE
    ):
        raise ValueError("Invalid health freshness threshold")

    pair = assess_recovery_pair(
        active, standby, reference=pair_reference
    )

    if pair.state is not PairAssessmentState.CURRENT_REFERENCE:
        state = {
            PairAssessmentState.INSUFFICIENT_EVIDENCE:
                EligibilityState.INSUFFICIENT_EVIDENCE,
            PairAssessmentState.CONFLICTING:
                EligibilityState.CONFLICTING,
            PairAssessmentState.REJECTED:
                EligibilityState.REJECTED,
        }[pair.state]

        return EligibilityAssessment(
            state,
            tuple("PAIR:"+reason for reason in pair.reason_codes),
        )

    rejected = []
    conflicting = []
    stale = []
    insufficient = []

    if active.status is not ComponentStatus.UNAVAILABLE:
        rejected.append("ACTIVE_UNAVAILABILITY_NOT_RECORDED")

    if standby.status is not ComponentStatus.HEALTHY:
        rejected.append("STANDBY_NOT_HEALTHY")

    if standby.config_verified is not True:
        rejected.append("STANDBY_CONFIGURATION_NOT_VERIFIED")

    for label, supplied, expected, component in (
        (
            "ACTIVE", active_health,
            expected_active_health, pair_reference.active,
        ),
        (
            "STANDBY", standby_health,
            expected_standby_health, pair_reference.standby,
        ),
    ):
        if type(expected) is not Layer2HealthReference:
            raise TypeError("Invalid independent health reference")

        if expected.component != component:
            conflicting.append(label+"_EXPECTED_BINDING_MISMATCH")

        if supplied is None:
            insufficient.append(label+"_HEALTH_MISSING")
            continue

        if type(supplied) is not Layer2HealthReference:
            raise TypeError("Invalid supplied health reference")

        if supplied.component != component:
            conflicting.append(label+"_COMPONENT_BINDING_MISMATCH")

        if supplied != expected:
            conflicting.append(label+"_REFERENCE_MISMATCH")

        for reference_label, reference in (
            ("SUPPLIED", supplied),
            ("EXPECTED", expected),
        ):
            domains = {
                item.domain: item
                for item in reference.observations
            }

            for domain in Layer2HealthDomain:
                prefix = (
                    label+"_"+reference_label+"_"+domain.value
                )

                item = domains.get(domain)

                if item is None:
                    insufficient.append(prefix+"_MISSING")
                    continue

                if item.observed_at > evaluated_at:
                    rejected.append(prefix+"_FUTURE")
                    continue

                if evaluated_at-item.observed_at >= maximum_age:
                    stale.append(prefix+"_STALE")
                    continue

                if item.state is HealthState.INDETERMINATE:
                    insufficient.append(prefix+"_INDETERMINATE")

                if label == "STANDBY":
                    if item.state not in (
                        HealthState.HEALTHY,
                        HealthState.INDETERMINATE,
                    ):
                        rejected.append(prefix+"_NOT_HEALTHY")

                elif domain is (
                    Layer2HealthDomain.COMPONENT_AVAILABILITY
                ):
                    if item.state not in (
                        HealthState.UNAVAILABLE,
                        HealthState.INDETERMINATE,
                    ):
                        rejected.append(prefix+"_FAILURE_NOT_RECORDED")

    if rejected:
        state = EligibilityState.REJECTED
    elif conflicting:
        state = EligibilityState.CONFLICTING
    elif stale:
        state = EligibilityState.STALE
    elif insufficient:
        state = EligibilityState.INSUFFICIENT_EVIDENCE
    else:
        return EligibilityAssessment(
            EligibilityState.REVIEWABLE_REFERENCE,
            ("RECOVERY_REFERENCE_REVIEWABLE",),
            pair_reference,
        )

    reasons = tuple(dict.fromkeys(
        rejected+conflicting+stale+insufficient
    ))

    return EligibilityAssessment(state, reasons)
