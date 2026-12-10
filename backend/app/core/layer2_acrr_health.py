"""Layer 2 ACRR offline remediation eligibility references.

Health references never establish authenticated evidence,
operational quarantine, remediation permission or restored trust.
"""

from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from enum import StrEnum

from backend.app.core.component_manager import SecurityComponent
from backend.app.models.acrr_models import RemediationRecord

from backend.app.core.layer2_aslfr_contracts import (
    reference_from_snapshot,
)

from backend.app.core.layer2_aslfr_health import (
    Layer2HealthReference,
    Layer2HealthDomain,
    HealthState,
    MAX_HEALTH_AGE,
)

from backend.app.core.layer2_acrr_contracts import (
    Layer2RemediationReference,
    RemediationContractState,
    assess_remediation_contract,
    _ReferenceOnly,
)


ACRR_ELIGIBILITY_VERSION = 1

READINESS_ASSERTIONS = (
    "quarantine_retained",
    "target_participation_excluded",
    "evidence_preserved",
    "remediation_plan_validated",
    "trusted_configuration_available",
    "rollback_reference_available",
    "active_component_protected",
)


class RemediationEligibilityState(StrEnum):
    REVIEWABLE_REFERENCE = "REVIEWABLE_REFERENCE"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    STALE = "STALE"
    CONFLICTING = "CONFLICTING"
    REJECTED = "REJECTED"


class _EligibilityReferenceOnly(_ReferenceOnly):
    __slots__ = ()

    operational_eligibility_established = property(lambda self: False)
    operational_health_verified = property(lambda self: False)
    operational_quarantine_verified = property(lambda self: False)
    remediation_plan_execution_authorized = property(lambda self: False)
    rollback_execution_authorized = property(lambda self: False)


def _identity(value):
    if (
        type(value) is not str
        or not 1 <= len(value) <= 256
        or any(not 33 <= ord(char) <= 126 for char in value)
    ):
        raise ValueError("Invalid observer identity")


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


@dataclass(frozen=True, slots=True)
class RemediationReadinessReference(_EligibilityReferenceOnly):
    remediation: Layer2RemediationReference
    observer_id: str
    observed_at: datetime
    evidence_sha256: str
    trusted_configuration_sha256: str
    policy_reference_sha256: str
    quarantine_retained: bool | None
    target_participation_excluded: bool | None
    evidence_preserved: bool | None
    remediation_plan_validated: bool | None
    trusted_configuration_available: bool | None
    rollback_reference_available: bool | None
    active_component_protected: bool | None

    def __post_init__(self):
        if type(self.remediation) is not Layer2RemediationReference:
            raise TypeError("Invalid remediation reference")

        _identity(self.observer_id)

        for name in (
            "evidence_sha256",
            "trusted_configuration_sha256",
            "policy_reference_sha256",
        ):
            _digest(getattr(self, name))

        object.__setattr__(
            self, "observed_at", _utc(self.observed_at)
        )

        for name in READINESS_ASSERTIONS:
            value = getattr(self, name)

            if value is not None and type(value) is not bool:
                raise TypeError("Invalid readiness assertion")


@dataclass(frozen=True, slots=True)
class RemediationEligibilityAssessment(_EligibilityReferenceOnly):
    state: RemediationEligibilityState
    reason_codes: tuple[str, ...]
    reference: Layer2RemediationReference | None = None

    @property
    def reviewable(self):
        return (
            self.state is
                RemediationEligibilityState.REVIEWABLE_REFERENCE
            and self.reference is not None
        )


def assess_remediation_eligibility(
    record,
    target,
    active,
    *,
    reference,
    expected_remediation_id,
    expected_recovery_id,
    expected_strategy_generation,
    expected_policy_version,
    expected_configuration_sha256,
    expected_policy_reference_sha256,
    target_health,
    expected_target_health,
    active_health,
    expected_active_health,
    readiness,
    expected_readiness,
    expected_readiness_observer,
    evaluated_at,
    maximum_age,
):
    """Assess offline readiness without restoring target trust."""

    evaluated_at = _utc(evaluated_at)
    _identity(expected_readiness_observer)

    if (
        type(maximum_age) is not timedelta
        or not timedelta(0) < maximum_age <= MAX_HEALTH_AGE
    ):
        raise ValueError("Invalid evidence freshness threshold")

    if (
        type(record) is not RemediationRecord
        or type(target) is not SecurityComponent
        or type(active) is not SecurityComponent
    ):
        raise TypeError("Invalid remediation snapshots")

    record, target, active = (
        replace(record), replace(target), replace(active)
    )

    prior = assess_remediation_contract(
        record,
        target,
        active,
        reference=reference,
        expected_remediation_id=expected_remediation_id,
        expected_recovery_id=expected_recovery_id,
        expected_strategy_generation=expected_strategy_generation,
        expected_policy_version=expected_policy_version,
        expected_configuration_sha256=expected_configuration_sha256,
        expected_policy_reference_sha256=
            expected_policy_reference_sha256,
        evaluated_at=evaluated_at,
    )

    rejected, conflicting, stale, insufficient = [], [], [], []

    buckets = {
        "REJECTED": rejected,
        "CONFLICTING": conflicting,
        "INSUFFICIENT_EVIDENCE": insufficient,
    }

    if prior.state is not RemediationContractState.CURRENT_REFERENCE:
        buckets[prior.state.value].extend(
            "CONTRACT:"+reason for reason in prior.reason_codes
        )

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

    def component_ref(component):
        try:
            return reference_from_snapshot(component)
        except (TypeError, ValueError):
            return None

    health_observers = set()
    observation_stamps = []

    def check_health(label, health, component, is_target):
        actual = component_ref(component)

        if health.component != actual:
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

            health_observers.add(observation.observer_id)
            observation_stamps.append(observation.observed_at)

            freshness(prefix, observation.observed_at)

            if observation.component != actual:
                conflicting.append(prefix+"_COMPONENT_MISMATCH")

            if is_target and domain is (
                Layer2HealthDomain.COMPONENT_AVAILABILITY
            ):
                if observation.state is HealthState.UNAVAILABLE:
                    continue

                if observation.state is HealthState.HEALTHY:
                    rejected.append(prefix+"_TARGET_AVAILABLE")
                else:
                    insufficient.append(prefix+"_ISOLATION_UNCERTAIN")

            elif is_target and domain is (
                Layer2HealthDomain.CONFIGURATION_INTEGRITY
            ):
                # The target must not be treated as trusted.
                if observation.state is HealthState.HEALTHY:
                    rejected.append(prefix+"_PREMATURE_TRUST")
                else:
                    # A nonhealthy integrity report is descriptive.
                    # It does not prove a trusted baseline exists.
                    continue

            elif observation.state is HealthState.HEALTHY:
                continue

            elif observation.state.value in (
                "UNKNOWN", "INDETERMINATE", "UNVERIFIED",
            ):
                insufficient.append(prefix+"_INDETERMINATE")

            else:
                rejected.append(prefix+"_NOT_HEALTHY")

    for label, health in compare(
        "TARGET_HEALTH", target_health,
        expected_target_health, Layer2HealthReference,
    ):
        check_health(label, health, target, True)

    for label, health in compare(
        "ACTIVE_HEALTH", active_health,
        expected_active_health, Layer2HealthReference,
    ):
        check_health(label, health, active, False)

    if expected_readiness_observer in health_observers:
        rejected.append("READINESS_HEALTH_OBSERVER_COLLISION")

    for label, item in compare(
        "READINESS", readiness,
        expected_readiness, RemediationReadinessReference,
    ):
        freshness(label, item.observed_at)

        if item.observed_at < record.updated_at:
            rejected.append(label+"_PREDATES_REMEDIATION_RECORD")

        if any(stamp > item.observed_at for stamp in observation_stamps):
            rejected.append(label+"_PREDATES_HEALTH_EVIDENCE")

        if reference is not None and item.remediation != reference:
            conflicting.append(label+"_REMEDIATION_MISMATCH")

        if (
            item.remediation.remediation_id != expected_remediation_id
            or item.remediation.recovery_id != expected_recovery_id
            or item.remediation.target != component_ref(target)
            or item.remediation.active != component_ref(active)
        ):
            conflicting.append(label+"_IDENTITY_MISMATCH")

        if item.observer_id != expected_readiness_observer:
            conflicting.append(label+"_OBSERVER_MISMATCH")

        if (
            item.trusted_configuration_sha256
            != expected_configuration_sha256
        ):
            conflicting.append(label+"_CONFIGURATION_MISMATCH")

        if item.policy_reference_sha256 != expected_policy_reference_sha256:
            conflicting.append(label+"_POLICY_MISMATCH")

        for name in READINESS_ASSERTIONS:
            assertion = getattr(item, name)

            if assertion is False:
                rejected.append(label+"_"+name.upper()+"_FALSE")
            elif assertion is None:
                insufficient.append(label+"_"+name.upper()+"_UNKNOWN")

    if rejected:
        state = RemediationEligibilityState.REJECTED
    elif conflicting:
        state = RemediationEligibilityState.CONFLICTING
    elif stale:
        state = RemediationEligibilityState.STALE
    elif insufficient:
        state = RemediationEligibilityState.INSUFFICIENT_EVIDENCE
    else:
        return RemediationEligibilityAssessment(
            RemediationEligibilityState.REVIEWABLE_REFERENCE,
            ("REMEDIATION_ELIGIBILITY_REFERENCE_REVIEWABLE",),
            reference,
        )

    return RemediationEligibilityAssessment(
        state,
        tuple(dict.fromkeys(
            rejected+conflicting+stale+insufficient
        )),
    )
