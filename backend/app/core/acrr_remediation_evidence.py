"""Non-executing Layer 1 ACRR remediation evidence contracts."""

from dataclasses import dataclass, fields, replace
from datetime import datetime, timedelta
from enum import Enum

from backend.app.core.component_manager import (
    ComponentManager,
    ComponentRole,
    ComponentStatus,
    SecurityComponent,
)
from backend.app.core.aslfr_failure_evidence import (
    component_snapshot_fingerprint,
)
from backend.app.core.health_integration import (
    IntegratedHealthAssessment,
)
from backend.app.models.acrr_models import RemediationRecord
from backend.app.models.health_models import HealthState
from backend.app.models.threat_models import (
    fingerprint,
    normalize_timestamp,
    validate_digest,
    validate_identifier,
    validate_integer,
)


MAX_EVIDENCE_AGE = timedelta(minutes=5)
MAX_GENERATION = 2**63 - 1

REQUIRED_ASSERTIONS = (
    "remediation_identity_consistent",
    "component_generations_consistent",
    "strategy_revision_consistent",
    "configuration_reference_consistent",
    "policy_reference_consistent",
    "quarantine_preserved_reported",
    "ownership_context_consistent",
)


class RemediationEligibilityState(str, Enum):
    BLOCKED = "BLOCKED"
    INDETERMINATE = "INDETERMINATE"
    EVIDENCE_CONSISTENT = "EVIDENCE_CONSISTENT"


def _validate_age(value):
    if (
        type(value) is not timedelta
        or value <= timedelta(0)
        or value > MAX_EVIDENCE_AGE
    ):
        raise ValueError("Invalid remediation evidence lifetime.")


def remediation_record_fingerprint(record):
    if type(record) is not RemediationRecord:
        raise TypeError("Expected RemediationRecord.")

    snapshot = replace(record)
    payload = {}

    for field in fields(snapshot):
        value = getattr(snapshot, field.name)

        if isinstance(value, Enum):
            value = value.value
        elif isinstance(value, datetime):
            value = normalize_timestamp(value).isoformat()
        elif value is not None and type(value) not in (
            str, int, bool
        ):
            raise TypeError("Unsupported remediation record field.")

        payload[field.name] = value

    return fingerprint(
        b"VYURAX:ACRR:REMEDIATION:RECORD:V1",
        payload,
    )


@dataclass(frozen=True, slots=True)
class RemediationOperationalEvidence:
    remediation_record_id: str
    component_fingerprint: str
    active_component_fingerprint: str
    strategy_generation: int
    configuration_digest: str
    policy_reference_digest: str
    health_assessment_id: str
    observer_id: str
    observed_at: datetime
    record_digest: str

    remediation_identity_consistent: bool | None = None
    component_generations_consistent: bool | None = None
    strategy_revision_consistent: bool | None = None
    configuration_reference_consistent: bool | None = None
    policy_reference_consistent: bool | None = None
    quarantine_preserved_reported: bool | None = None
    ownership_context_consistent: bool | None = None

    def __post_init__(self):
        for name in (
            "remediation_record_id",
            "component_fingerprint",
            "active_component_fingerprint",
            "configuration_digest",
            "policy_reference_digest",
            "health_assessment_id",
            "record_digest",
        ):
            validate_digest(getattr(self, name))

        validate_integer(
            self.strategy_generation, 0, MAX_GENERATION
        )
        validate_identifier(self.observer_id)

        object.__setattr__(
            self,
            "observed_at",
            normalize_timestamp(self.observed_at),
        )

        for name in REQUIRED_ASSERTIONS:
            value = getattr(self, name)
            if value is not None and type(value) is not bool:
                raise TypeError(
                    f"Invalid remediation assertion: {name}"
                )

    def payload(self):
        return {
            "remediation_record_id": self.remediation_record_id,
            "component_fingerprint": self.component_fingerprint,
            "active_component_fingerprint":
                self.active_component_fingerprint,
            "strategy_generation": self.strategy_generation,
            "configuration_digest": self.configuration_digest,
            "policy_reference_digest": self.policy_reference_digest,
            "health_assessment_id": self.health_assessment_id,
            "observer_id": self.observer_id,
            "observed_at": self.observed_at.isoformat(),
            "record_digest": self.record_digest,
            **{
                name: getattr(self, name)
                for name in REQUIRED_ASSERTIONS
            },
        }

    @property
    def evidence_id(self):
        return fingerprint(
            b"VYURAX:ACRR:OPERATIONAL:EVIDENCE:V1",
            self.payload(),
        )


@dataclass(frozen=True, slots=True)
class RemediationEligibilityAssessment:
    state: RemediationEligibilityState
    remediation_record_id: str
    component_fingerprint: str
    active_component_fingerprint: str
    evidence_id: str | None
    health_assessment_id: str | None
    strategy_generation: int
    configuration_digest: str
    policy_reference_digest: str
    expected_observer_id: str
    evaluated_at: datetime
    max_age: timedelta
    evidence_valid_until: datetime | None
    reasons: tuple[str, ...]

    @property
    def assessment_id(self):
        return fingerprint(
            b"VYURAX:ACRR:OPERATIONAL:ASSESSMENT:V1",
            {
                "state": self.state.value,
                "remediation_record_id":
                    self.remediation_record_id,
                "component_fingerprint":
                    self.component_fingerprint,
                "active_component_fingerprint":
                    self.active_component_fingerprint,
                "evidence_id": self.evidence_id,
                "health_assessment_id":
                    self.health_assessment_id,
                "strategy_generation":
                    self.strategy_generation,
                "configuration_digest":
                    self.configuration_digest,
                "policy_reference_digest":
                    self.policy_reference_digest,
                "expected_observer_id":
                    self.expected_observer_id,
                "evaluated_at": self.evaluated_at.isoformat(),
                "max_age_microseconds":
                    self.max_age // timedelta(microseconds=1),
                "evidence_valid_until": (
                    self.evidence_valid_until.isoformat()
                    if self.evidence_valid_until is not None
                    else None
                ),
                "reasons": self.reasons,
            },
        )

    @property
    def operational_evidence_authenticated(self):
        return False

    @property
    def operational_remediation_eligibility_established(self):
        return False

    @property
    def durable_ownership_verified(self):
        return False

    @property
    def durable_strategy_revision_verified(self):
        return False

    @property
    def remediation_authorized(self):
        return False

    @property
    def automatic_remediation_authorized(self):
        return False

    @property
    def reintegration_authorized(self):
        return False

    @property
    def component_mutation_authorized(self):
        return False

    @property
    def trust_restoration_authorized(self):
        return False


class RemediationEligibilityService:
    @staticmethod
    def assess(
        record,
        component,
        active_component,
        health,
        evidence,
        *,
        expected_strategy_generation,
        expected_configuration_digest,
        expected_policy_reference_digest,
        expected_policy_version,
        expected_observer_id,
        evaluated_at,
        max_age,
    ):
        if type(record) is not RemediationRecord:
            raise TypeError("Invalid remediation record.")

        if (
            type(component) is not SecurityComponent
            or type(active_component) is not SecurityComponent
        ):
            raise TypeError("Invalid component snapshots.")

        if (
            health is not None
            and type(health) is not IntegratedHealthAssessment
        ):
            raise TypeError("Invalid health assessment.")

        if (
            evidence is not None
            and type(evidence) is not RemediationOperationalEvidence
        ):
            raise TypeError("Invalid remediation evidence.")

        _validate_age(max_age)

        evaluated_at = normalize_timestamp(evaluated_at)

        validate_identifier(expected_observer_id)
        validate_identifier(expected_policy_version)
        validate_digest(expected_configuration_digest)
        validate_digest(expected_policy_reference_digest)
        validate_integer(
            expected_strategy_generation, 0, MAX_GENERATION
        )

        record = replace(record)
        component = replace(component)
        active_component = replace(active_component)

        ComponentManager._validate_component(component)
        ComponentManager._validate_component(active_component)

        record_id = remediation_record_fingerprint(record)
        component_id = component_snapshot_fingerprint(component)
        active_id = component_snapshot_fingerprint(active_component)

        blocked = []
        missing = []
        expiry_candidates = []

        for condition, reason in (
            (
                record.layer_id
                    == component.layer_id
                    == active_component.layer_id
                    == 1,
                "LAYER_SCOPE_MISMATCH",
            ),
            (
                record.formation
                    == component.formation.value
                    == active_component.formation.value,
                "FORMATION_MISMATCH",
            ),
            (
                record.function
                    == component.function
                    == active_component.function,
                "FUNCTION_MISMATCH",
            ),
            (
                record.component_id == component.component_id,
                "REMEDIATION_COMPONENT_MISMATCH",
            ),
            (
                record.active_component_id
                    == active_component.component_id,
                "ACTIVE_COMPONENT_MISMATCH",
            ),
            (
                component.component_id
                    != active_component.component_id,
                "COMPONENT_ID_COLLISION",
            ),
            (
                component.role is ComponentRole.STANDBY,
                "REMEDIATION_TARGET_NOT_STANDBY",
            ),
            (
                active_component.role is ComponentRole.ACTIVE,
                "ACTIVE_ROLE_MISMATCH",
            ),
            (
                component.standby_for
                    == active_component.component_id,
                "STANDBY_ASSIGNMENT_MISMATCH",
            ),
            (
                record.component_generation
                    == component.component_generation,
                "COMPONENT_GENERATION_MISMATCH",
            ),
            (
                record.active_component_generation
                    == active_component.component_generation,
                "ACTIVE_GENERATION_MISMATCH",
            ),
            (
                record.strategy_generation
                    == expected_strategy_generation,
                "STRATEGY_GENERATION_MISMATCH",
            ),
            (
                record.policy_version == expected_policy_version,
                "POLICY_VERSION_MISMATCH",
            ),
            (
                component.status in (
                    ComponentStatus.FENCED,
                    ComponentStatus.COMPROMISED,
                ),
                "TARGET_NOT_QUARANTINED",
            ),
            (
                component.config_verified is False,
                "TARGET_TRUST_NOT_INVALIDATED",
            ),
            (
                active_component.status is ComponentStatus.HEALTHY,
                "ACTIVE_COMPONENT_NOT_HEALTHY",
            ),
            (
                active_component.config_verified is True,
                "ACTIVE_CONFIGURATION_UNVERIFIED",
            ),
            (
                component.component_generation < MAX_GENERATION,
                "TARGET_GENERATION_EXHAUSTED",
            ),
            (
                expected_strategy_generation > 0,
                "STRATEGY_GENERATION_UNESTABLISHED",
            ),
        ):
            if not condition:
                blocked.append(reason)

        from backend.app.models.acrr_models import (
            is_terminal_remediation_state,
        )

        if is_terminal_remediation_state(record.state):
            blocked.append("TERMINAL_REMEDIATION_RECORD")

        if normalize_timestamp(record.updated_at) > evaluated_at:
            blocked.append("FUTURE_REMEDIATION_RECORD")

        if health is None:
            missing.append("HEALTH_ASSESSMENT_MISSING")
        else:
            if health.component_id != component.component_id:
                blocked.append("HEALTH_COMPONENT_MISMATCH")

            if health.evaluated_at > evaluated_at:
                blocked.append("FUTURE_HEALTH_ASSESSMENT")

            health_age = min(max_age, health.max_age)

            if evaluated_at - health.evaluated_at > health_age:
                missing.append("STALE_HEALTH_ASSESSMENT")

            expiry_candidates.append(
                health.evaluated_at + health_age
            )

            if not health.complete:
                missing.append("HEALTH_DOMAINS_INCOMPLETE")

            for observation in health.observations:
                if observation.observer_id != expected_observer_id:
                    blocked.append("HEALTH_OBSERVER_MISMATCH")

                if observation.observed_at > evaluated_at:
                    blocked.append("FUTURE_HEALTH_OBSERVATION")
                    continue

                expiry_candidates.append(
                    observation.observed_at + health_age
                )

                effective = observation.effective_state(
                    evaluated_at, health_age
                )

                if effective in (
                    HealthState.STALE,
                    HealthState.INDETERMINATE,
                ):
                    missing.append("HEALTH_OBSERVATION_INCONCLUSIVE")

        if evidence is None:
            missing.append("REMEDIATION_EVIDENCE_MISSING")
        else:
            for actual, expected, reason in (
                (
                    evidence.remediation_record_id,
                    record_id,
                    "REMEDIATION_RECORD_BINDING_MISMATCH",
                ),
                (
                    evidence.component_fingerprint,
                    component_id,
                    "TARGET_SNAPSHOT_MISMATCH",
                ),
                (
                    evidence.active_component_fingerprint,
                    active_id,
                    "ACTIVE_SNAPSHOT_MISMATCH",
                ),
                (
                    evidence.strategy_generation,
                    expected_strategy_generation,
                    "EVIDENCE_STRATEGY_GENERATION_MISMATCH",
                ),
                (
                    evidence.configuration_digest,
                    expected_configuration_digest,
                    "CONFIGURATION_DIGEST_MISMATCH",
                ),
                (
                    evidence.policy_reference_digest,
                    expected_policy_reference_digest,
                    "POLICY_REFERENCE_MISMATCH",
                ),
                (
                    evidence.observer_id,
                    expected_observer_id,
                    "OBSERVER_MISMATCH",
                ),
            ):
                if actual != expected:
                    blocked.append(reason)

            if evidence.observed_at > evaluated_at:
                blocked.append("FUTURE_REMEDIATION_EVIDENCE")

            elif evaluated_at - evidence.observed_at > max_age:
                blocked.append("STALE_REMEDIATION_EVIDENCE")

            if evidence.observed_at < record.updated_at:
                blocked.append("EVIDENCE_PRECEDES_RECORD")

            expiry_candidates.append(
                evidence.observed_at + max_age
            )

            if health is not None:
                if evidence.health_assessment_id != health.assessment_id:
                    blocked.append("HEALTH_BINDING_MISMATCH")

                if health.evaluated_at > evidence.observed_at:
                    blocked.append("HEALTH_EVIDENCE_ORDER_MISMATCH")

            for name in REQUIRED_ASSERTIONS:
                value = getattr(evidence, name)
                if value is False:
                    blocked.append(name.upper() + "_FALSE")
                elif value is None:
                    missing.append(name.upper() + "_UNKNOWN")

        if blocked:
            state = RemediationEligibilityState.BLOCKED
        elif missing:
            state = RemediationEligibilityState.INDETERMINATE
        else:
            state = RemediationEligibilityState.EVIDENCE_CONSISTENT

        return RemediationEligibilityAssessment(
            state=state,
            remediation_record_id=record_id,
            component_fingerprint=component_id,
            active_component_fingerprint=active_id,
            evidence_id=(
                evidence.evidence_id
                if evidence is not None else None
            ),
            health_assessment_id=(
                health.assessment_id
                if health is not None else None
            ),
            strategy_generation=expected_strategy_generation,
            configuration_digest=expected_configuration_digest,
            policy_reference_digest=expected_policy_reference_digest,
            expected_observer_id=expected_observer_id,
            evaluated_at=evaluated_at,
            max_age=max_age,
            evidence_valid_until=(
                min(expiry_candidates)
                if state is RemediationEligibilityState.EVIDENCE_CONSISTENT
                and expiry_candidates
                else None
            ),
            reasons=tuple(dict.fromkeys(blocked + missing)),
        )
