"""Layer 2 CADR offline health and timing reference contracts.

No live monitoring, strategy activation, ownership acquisition,
configuration changes or operational rotation authority.
"""

from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from enum import StrEnum

from backend.app.core.component_manager import (
    SecurityComponent,
    ComponentStatus,
)

from backend.app.core.layer2_zones import ReferenceDecision

from backend.app.core.layer2_aslfr_health import (
    Layer2HealthReference,
    Layer2HealthDomain,
    HealthState,
    MAX_HEALTH_AGE,
)

from backend.app.core.layer2_aslfr_contracts import (
    reference_from_snapshot,
)

from backend.app.core.layer2_cadr_contracts import (
    Layer2RotationReference,
    RotationContractState,
    assess_rotation_contract,
)


CADR_ELIGIBILITY_VERSION = 1
MAX_REFERENCE_ATTEMPTS = 1024
MAX_TIMING_WINDOW = timedelta(days=7)


class RotationEligibilityState(StrEnum):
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
    ownership_acquisition_authorized = property(lambda self: False)
    durable_ownership_verified = property(lambda self: False)
    durable_revision_verified = property(lambda self: False)
    operational_evidence_authenticated = property(lambda self: False)
    operational_eligibility_established = property(lambda self: False)
    operational_rate_limit_enforced = property(lambda self: False)
    operational_rotation_completed = property(lambda self: False)
    live_configuration_verified = property(lambda self: False)
    live_segmentation_verified = property(lambda self: False)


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


def _duration(value):
    if (
        type(value) is not timedelta
        or not timedelta(0) < value <= MAX_TIMING_WINDOW
    ):
        raise ValueError("Invalid timing duration")


@dataclass(frozen=True, slots=True)
class RotationTimingPolicy(_ReferenceOnly):
    minimum_interval: timedelta
    attempt_window: timedelta
    maximum_attempts: int

    def __post_init__(self):
        _duration(self.minimum_interval)
        _duration(self.attempt_window)

        if (
            type(self.maximum_attempts) is not int
            or not 1 <= self.maximum_attempts
                <= MAX_REFERENCE_ATTEMPTS
        ):
            raise ValueError("Invalid maximum attempts")


@dataclass(frozen=True, slots=True)
class RotationAttemptReference(_ReferenceOnly):
    operation_id: str
    attempted_at: datetime

    def __post_init__(self):
        _identity(self.operation_id)

        object.__setattr__(
            self, "attempted_at", _utc(self.attempted_at)
        )


@dataclass(frozen=True, slots=True)
class RotationTimingReference(_ReferenceOnly):
    rotation: Layer2RotationReference
    observer_id: str
    observed_at: datetime
    evidence_sha256: str
    policy: RotationTimingPolicy
    attempts: tuple[RotationAttemptReference, ...]
    last_completed_rotation_at: datetime | None
    history_complete: bool | None

    def __post_init__(self):
        _identity(self.observer_id)
        _digest(self.evidence_sha256)

        if type(self.rotation) is not Layer2RotationReference:
            raise TypeError("Invalid rotation reference")

        if type(self.policy) is not RotationTimingPolicy:
            raise TypeError("Invalid timing policy")

        object.__setattr__(
            self, "observed_at", _utc(self.observed_at)
        )

        if self.last_completed_rotation_at is not None:
            object.__setattr__(
                self,
                "last_completed_rotation_at",
                _utc(self.last_completed_rotation_at),
            )

        if (
            self.history_complete is not None
            and type(self.history_complete) is not bool
        ):
            raise TypeError("Invalid completeness assertion")

        if (
            type(self.attempts) is not tuple
            or len(self.attempts) > MAX_REFERENCE_ATTEMPTS
        ):
            raise ValueError("Invalid attempt inventory")

        identities = set()

        for attempt in self.attempts:
            if type(attempt) is not RotationAttemptReference:
                raise TypeError("Invalid attempt reference")

            if attempt.operation_id in identities:
                raise ValueError("Duplicate attempt identity")

            identities.add(attempt.operation_id)

        object.__setattr__(
            self,
            "attempts",
            tuple(sorted(
                self.attempts,
                key=lambda item: (
                    item.attempted_at,
                    item.operation_id,
                ),
            )),
        )


@dataclass(frozen=True, slots=True)
class RotationReadinessReference(_ReferenceOnly):
    rotation: Layer2RotationReference
    observer_id: str
    observed_at: datetime
    evidence_sha256: str
    current_configuration_sha256: str
    target_configuration_sha256: str
    current_configuration_verified: bool | None
    target_configuration_validated: bool | None
    target_strategy_compatible: bool | None
    rollback_reference_available: bool | None

    def __post_init__(self):
        if type(self.rotation) is not Layer2RotationReference:
            raise TypeError("Invalid rotation reference")

        _identity(self.observer_id)
        _digest(self.evidence_sha256)
        _digest(self.current_configuration_sha256)
        _digest(self.target_configuration_sha256)

        object.__setattr__(
            self, "observed_at", _utc(self.observed_at)
        )

        for name in (
            "current_configuration_verified",
            "target_configuration_validated",
            "target_strategy_compatible",
            "rollback_reference_available",
        ):
            value = getattr(self, name)

            if value is not None and type(value) is not bool:
                raise TypeError("Invalid readiness assertion")


@dataclass(frozen=True, slots=True)
class RotationEligibilityAssessment(_ReferenceOnly):
    state: RotationEligibilityState
    reason_codes: tuple[str, ...]
    reference: Layer2RotationReference | None = None

    @property
    def reviewable(self):
        return (
            self.state is RotationEligibilityState.REVIEWABLE_REFERENCE
            and self.reference is not None
        )


def assess_rotation_eligibility(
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
    evaluated_at,
    maximum_age,
):
    """Recompute CADR compatibility, health and timing references."""

    evaluated_at = _utc(evaluated_at)

    _identity(expected_readiness_observer)
    _identity(expected_timing_observer)

    if (
        type(maximum_age) is not timedelta
        or not timedelta(0) < maximum_age <= MAX_HEALTH_AGE
    ):
        raise ValueError("Invalid evidence freshness threshold")

    if type(component) is not SecurityComponent:
        raise TypeError("Invalid component snapshot")

    component = replace(component)

    contract = assess_rotation_contract(
        current,
        target,
        component,
        operation_id=operation_id,
        reference=reference,
        expected_revision=expected_revision,
        expected_target_configuration_sha256=
            expected_target_configuration_sha256,
        evaluated_at=evaluated_at,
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

    if contract.state is not RotationContractState.CURRENT_REFERENCE:
        buckets[contract.state.value].extend(
            "COMPATIBILITY:"+reason
            for reason in contract.reason_codes
        )

    if component.status is not ComponentStatus.HEALTHY:
        rejected.append("COMPONENT_NOT_HEALTHY")

    if component.config_verified is not True:
        rejected.append("COMPONENT_CONFIGURATION_UNVERIFIED")

    if expected_readiness_observer == expected_timing_observer:
        rejected.append("REFERENCE_OBSERVER_COLLISION")

    def freshness(label, timestamp):
        if timestamp > evaluated_at:
            rejected.append(label+"_FUTURE")

        elif evaluated_at-timestamp >= maximum_age:
            stale.append(label+"_STALE")

    def compare(label, supplied, expected, model):
        if type(expected) is not model:
            raise TypeError("Invalid expected "+label)

        if supplied is None:
            insufficient.append(label+"_MISSING")
            return (("EXPECTED_"+label, expected),)

        if type(supplied) is not model:
            raise TypeError("Invalid supplied "+label)

        if supplied != expected:
            conflicting.append(label+"_REFERENCE_MISMATCH")

        return (
            ("SUPPLIED_"+label, supplied),
            ("EXPECTED_"+label, expected),
        )

    try:
        component_ref = reference_from_snapshot(component)

    except (TypeError, ValueError):
        component_ref = None

    for label, health in compare(
        "HEALTH",
        component_health,
        expected_component_health,
        Layer2HealthReference,
    ):
        if health.component != component_ref:
            conflicting.append(label+"_COMPONENT_MISMATCH")

        observations = {
            item.domain: item
            for item in health.observations
        }

        for domain in Layer2HealthDomain:
            prefix = label+":"+domain.value

            observation = observations.get(domain)

            if observation is None:
                insufficient.append(prefix+"_MISSING")
                continue

            if observation.component != component_ref:
                conflicting.append(prefix+"_COMPONENT_MISMATCH")

            freshness(prefix, observation.observed_at)

            if observation.state is HealthState.HEALTHY:
                continue

            if observation.state.value in (
                "UNKNOWN", "INDETERMINATE", "UNVERIFIED",
            ):
                insufficient.append(prefix+"_INDETERMINATE")
            else:
                rejected.append(prefix+"_NOT_HEALTHY")

    for label, current_readiness in compare(
        "READINESS",
        readiness,
        expected_readiness,
        RotationReadinessReference,
    ):
        if (
            reference is not None
            and current_readiness.rotation != reference
        ):
            conflicting.append(label+"_ROTATION_MISMATCH")

        if (
            current_readiness.rotation.operation_id != operation_id
            or current_readiness.rotation.component != component_ref
        ):
            conflicting.append(label+"_IDENTITY_MISMATCH")

        if current_readiness.observer_id != expected_readiness_observer:
            conflicting.append(label+"_OBSERVER_MISMATCH")

        freshness(label, current_readiness.observed_at)

        if (
            current_readiness.current_configuration_sha256
            != expected_revision.configuration_sha256
        ):
            conflicting.append(label+"_CURRENT_CONFIG_MISMATCH")

        if (
            current_readiness.target_configuration_sha256
            != expected_target_configuration_sha256
        ):
            conflicting.append(label+"_TARGET_CONFIG_MISMATCH")

        for field in (
            "current_configuration_verified",
            "target_configuration_validated",
            "target_strategy_compatible",
            "rollback_reference_available",
        ):
            value = getattr(current_readiness, field)

            if value is False:
                rejected.append(label+"_"+field.upper()+"_FALSE")
            elif value is None:
                insufficient.append(label+"_"+field.upper()+"_UNKNOWN")

    for label, current_timing in compare(
        "TIMING",
        timing,
        expected_timing,
        RotationTimingReference,
    ):
        if (
            reference is not None
            and current_timing.rotation != reference
        ):
            conflicting.append(label+"_ROTATION_MISMATCH")

        if (
            current_timing.rotation.operation_id != operation_id
            or current_timing.rotation.component != component_ref
        ):
            conflicting.append(label+"_IDENTITY_MISMATCH")

        if current_timing.observer_id != expected_timing_observer:
            conflicting.append(label+"_OBSERVER_MISMATCH")

        freshness(label, current_timing.observed_at)

        if current_timing.history_complete is not True:
            insufficient.append(label+"_HISTORY_INCOMPLETE")

        policy = current_timing.policy
        last = current_timing.last_completed_rotation_at

        if last is not None:
            if (
                last > current_timing.observed_at
                or last > evaluated_at
            ):
                rejected.append(label+"_FUTURE_COMPLETION")

            elif evaluated_at-last < policy.minimum_interval:
                rejected.append(label+"_COOLDOWN_ACTIVE")

        cutoff = evaluated_at-policy.attempt_window
        count = 0

        for attempt in current_timing.attempts:
            if attempt.operation_id == operation_id:
                conflicting.append(label+"_OPERATION_REPLAY")

            if (
                attempt.attempted_at > current_timing.observed_at
                or attempt.attempted_at > evaluated_at
            ):
                rejected.append(label+"_FUTURE_ATTEMPT")

            elif cutoff < attempt.attempted_at <= evaluated_at:
                count += 1

        if count >= policy.maximum_attempts:
            rejected.append(label+"_ATTEMPT_LIMIT_REACHED")

    if rejected:
        state = RotationEligibilityState.REJECTED
    elif conflicting:
        state = RotationEligibilityState.CONFLICTING
    elif stale:
        state = RotationEligibilityState.STALE
    elif insufficient:
        state = RotationEligibilityState.INSUFFICIENT_EVIDENCE
    else:
        return RotationEligibilityAssessment(
            RotationEligibilityState.REVIEWABLE_REFERENCE,
            ("ROTATION_ELIGIBILITY_REFERENCE_REVIEWABLE",),
            reference,
        )

    return RotationEligibilityAssessment(
        state,
        tuple(dict.fromkeys(
            rejected+conflicting+stale+insufficient
        )),
    )
