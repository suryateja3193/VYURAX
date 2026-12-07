"""Non-executing Layer 1 ACRR coordination and verification."""

from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from enum import Enum

from backend.app.core.acrr_remediation_evidence import (
    MAX_EVIDENCE_AGE,
    remediation_record_fingerprint,
)

from backend.app.core.acrr_remediation_safeguards import (
    RemediationSafeguardService,
    RemediationSafeguardState,
)

from backend.app.core.aslfr_failure_evidence import (
    component_snapshot_fingerprint,
)

from backend.app.core.component_manager import (
    ComponentRole,
    ComponentStatus,
    SecurityComponent,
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
)


VERIFICATION_CHECKS = (
    "remediation_result_reported",
    "journal_consistent_reported",
    "configuration_verified_reported",
    "target_identity_verified_reported",
    "quarantine_preserved_reported",
    "active_component_unchanged_reported",
    "ownership_context_verified_reported",
    "rollback_context_verified_reported",
    "independent_verification_reported",
)


class RemediationCoordinationState(str, Enum):
    BLOCKED = "BLOCKED"
    INDETERMINATE = "INDETERMINATE"
    PREPARED = "PREPARED"
    VERIFIED_CONSISTENT = "VERIFIED_CONSISTENT"


def _validate_age(value):
    if (
        type(value) is not timedelta
        or value <= timedelta(0)
        or value > MAX_EVIDENCE_AGE
    ):
        raise ValueError("Invalid coordination evidence lifetime.")


@dataclass(frozen=True, slots=True)
class RemediationPreparation:
    state: RemediationCoordinationState
    safeguard_assessment_id: str
    remediation_record_id: str
    target_fingerprint: str
    active_fingerprint: str
    policy_id: str
    revision_id: str
    expected_configuration_digest: str
    expected_observer_id: str
    prepared_at: datetime
    max_age: timedelta
    evidence_valid_until: datetime | None
    reasons: tuple[str, ...]

    @property
    def preparation_id(self):
        return fingerprint(
            b"VYURAX:ACRR:COORDINATION:PREPARATION:V1",
            {
                "state": self.state.value,
                "safeguard_assessment_id":
                    self.safeguard_assessment_id,
                "remediation_record_id":
                    self.remediation_record_id,
                "target_fingerprint": self.target_fingerprint,
                "active_fingerprint": self.active_fingerprint,
                "policy_id": self.policy_id,
                "revision_id": self.revision_id,
                "expected_configuration_digest":
                    self.expected_configuration_digest,
                "expected_observer_id":
                    self.expected_observer_id,
                "prepared_at": self.prepared_at.isoformat(),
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
    def remediation_authorized(self):
        return False

    @property
    def automatic_remediation_authorized(self):
        return False

    @property
    def ownership_reserved(self):
        return False

    @property
    def durable_preparation_established(self):
        return False

    @property
    def reintegration_authorized(self):
        return False

    @property
    def trust_restoration_authorized(self):
        return False

    @property
    def component_mutation_authorized(self):
        return False


@dataclass(frozen=True, slots=True)
class RemediationVerificationEvidence:
    preparation_id: str
    remediation_id: str
    verification_id: str
    verifier_id: str
    observed_at: datetime
    journal_digest: str
    remediation_record_id: str
    target_result_fingerprint: str
    active_result_fingerprint: str
    revision_id: str
    configuration_digest: str
    post_health_assessment_id: str
    record_digest: str

    remediation_result_reported: bool | None = None
    journal_consistent_reported: bool | None = None
    configuration_verified_reported: bool | None = None
    target_identity_verified_reported: bool | None = None
    quarantine_preserved_reported: bool | None = None
    active_component_unchanged_reported: bool | None = None
    ownership_context_verified_reported: bool | None = None
    rollback_context_verified_reported: bool | None = None
    independent_verification_reported: bool | None = None

    def __post_init__(self):
        for name in (
            "preparation_id",
            "journal_digest",
            "remediation_record_id",
            "target_result_fingerprint",
            "active_result_fingerprint",
            "revision_id",
            "configuration_digest",
            "post_health_assessment_id",
            "record_digest",
        ):
            validate_digest(getattr(self, name))

        for name in (
            "remediation_id",
            "verification_id",
            "verifier_id",
        ):
            validate_identifier(getattr(self, name))

        object.__setattr__(
            self,
            "observed_at",
            normalize_timestamp(self.observed_at),
        )

        for name in VERIFICATION_CHECKS:
            value = getattr(self, name)

            if value is not None and type(value) is not bool:
                raise TypeError(
                    f"Invalid verification assertion: {name}"
                )

    @property
    def evidence_id(self):
        return fingerprint(
            b"VYURAX:ACRR:COORDINATION:VERIFICATION:V1",
            {
                "preparation_id": self.preparation_id,
                "remediation_id": self.remediation_id,
                "verification_id": self.verification_id,
                "verifier_id": self.verifier_id,
                "observed_at": self.observed_at.isoformat(),
                "journal_digest": self.journal_digest,
                "remediation_record_id":
                    self.remediation_record_id,
                "target_result_fingerprint":
                    self.target_result_fingerprint,
                "active_result_fingerprint":
                    self.active_result_fingerprint,
                "revision_id": self.revision_id,
                "configuration_digest":
                    self.configuration_digest,
                "post_health_assessment_id":
                    self.post_health_assessment_id,
                "record_digest": self.record_digest,
                **{
                    name: getattr(self, name)
                    for name in VERIFICATION_CHECKS
                },
            },
        )


@dataclass(frozen=True, slots=True)
class RemediationVerificationAssessment:
    state: RemediationCoordinationState
    preparation_id: str
    evidence_id: str | None
    post_health_assessment_id: str | None
    expected_verifier_id: str
    expected_verification_id: str
    evaluated_at: datetime
    reasons: tuple[str, ...]

    @property
    def assessment_id(self):
        return fingerprint(
            b"VYURAX:ACRR:COORDINATION:ASSESSMENT:V1",
            {
                "state": self.state.value,
                "preparation_id": self.preparation_id,
                "evidence_id": self.evidence_id,
                "post_health_assessment_id":
                    self.post_health_assessment_id,
                "expected_verifier_id":
                    self.expected_verifier_id,
                "expected_verification_id":
                    self.expected_verification_id,
                "evaluated_at": self.evaluated_at.isoformat(),
                "reasons": self.reasons,
            },
        )

    @property
    def operational_evidence_authenticated(self):
        return False

    @property
    def independent_verifier_authenticated(self):
        return False

    @property
    def durable_journal_verified(self):
        return False

    @property
    def durable_ownership_verified(self):
        return False

    @property
    def operational_remediation_completed(self):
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
    def trust_restoration_authorized(self):
        return False

    @property
    def component_mutation_authorized(self):
        return False


class RemediationCoordinationService:
    @staticmethod
    def prepare(
        record,
        component,
        active_component,
        health,
        operational_evidence,
        policy,
        revision,
        ownership,
        safeguard_evidence,
        *,
        expected_observer_id,
        prepared_at,
        max_age,
    ):
        prepared_at = normalize_timestamp(prepared_at)
        validate_identifier(expected_observer_id)
        _validate_age(max_age)

        if type(record) is not RemediationRecord:
            raise TypeError("Invalid remediation record.")

        if (
            type(component) is not SecurityComponent
            or type(active_component) is not SecurityComponent
        ):
            raise TypeError("Invalid component snapshots.")

        record = replace(record)
        component = replace(component)
        active_component = replace(active_component)

        safeguard = RemediationSafeguardService.assess(
            record,
            component,
            active_component,
            health,
            operational_evidence,
            policy,
            revision,
            ownership,
            safeguard_evidence,
            expected_observer_id=expected_observer_id,
            evaluated_at=prepared_at,
            max_age=max_age,
        )

        valid_until = None

        if safeguard.state is RemediationSafeguardState.BLOCKED:
            state = RemediationCoordinationState.BLOCKED

        elif (
            safeguard.state
            is not RemediationSafeguardState.EVIDENCE_CONSISTENT
        ):
            state = RemediationCoordinationState.INDETERMINATE

        elif safeguard.evidence_valid_until is None:
            state = RemediationCoordinationState.INDETERMINATE

        else:
            state = RemediationCoordinationState.PREPARED
            valid_until = min(
                safeguard.evidence_valid_until,
                prepared_at + max_age,
            )

        return RemediationPreparation(
            state=state,
            safeguard_assessment_id=safeguard.assessment_id,
            remediation_record_id=
                remediation_record_fingerprint(record),
            target_fingerprint=
                component_snapshot_fingerprint(component),
            active_fingerprint=
                component_snapshot_fingerprint(active_component),
            policy_id=policy.policy_id,
            revision_id=revision.revision_id,
            expected_configuration_digest=
                policy.configuration_digest,
            expected_observer_id=expected_observer_id,
            prepared_at=prepared_at,
            max_age=max_age,
            evidence_valid_until=valid_until,
            reasons=safeguard.reasons,
        )

    @staticmethod
    def verify(
        record,
        component,
        active_component,
        health,
        operational_evidence,
        policy,
        revision,
        ownership,
        safeguard_evidence,
        record_result,
        target_result,
        active_result,
        revision_result,
        post_health,
        verification_evidence,
        *,
        expected_observer_id,
        expected_verifier_id,
        expected_verification_id,
        prepared_at,
        evaluated_at,
        max_age,
    ):
        from backend.app.core.cadr_strategy_evidence import (
            StrategyRevisionSnapshot,
        )

        prepared_at = normalize_timestamp(prepared_at)
        evaluated_at = normalize_timestamp(evaluated_at)

        validate_identifier(expected_observer_id)
        validate_identifier(expected_verifier_id)
        validate_identifier(expected_verification_id)
        _validate_age(max_age)

        if (
            verification_evidence is not None
            and type(verification_evidence)
                is not RemediationVerificationEvidence
        ):
            raise TypeError("Invalid verification evidence.")

        if (
            record_result is not None
            and type(record_result) is not RemediationRecord
        ):
            raise TypeError("Invalid resulting remediation record.")

        for value in (target_result, active_result):
            if (
                value is not None
                and type(value) is not SecurityComponent
            ):
                raise TypeError("Invalid resulting component.")

        if (
            revision_result is not None
            and type(revision_result)
                is not StrategyRevisionSnapshot
        ):
            raise TypeError("Invalid resulting strategy revision.")

        if (
            post_health is not None
            and type(post_health) is not IntegratedHealthAssessment
        ):
            raise TypeError("Invalid post-remediation health.")

        preparation = RemediationCoordinationService.prepare(
            record,
            component,
            active_component,
            health,
            operational_evidence,
            policy,
            revision,
            ownership,
            safeguard_evidence,
            expected_observer_id=expected_observer_id,
            prepared_at=prepared_at,
            max_age=max_age,
        )

        blocked = []
        missing = []

        if preparation.state is RemediationCoordinationState.BLOCKED:
            blocked.append("PREPARATION_BLOCKED")

        elif preparation.state is not RemediationCoordinationState.PREPARED:
            missing.append("PREPARATION_INDETERMINATE")

        if expected_observer_id == expected_verifier_id:
            blocked.append("VERIFIER_OBSERVER_COLLISION")

        if evaluated_at < prepared_at:
            blocked.append("VERIFICATION_PRECEDES_PREPARATION")

        if (
            preparation.evidence_valid_until is not None
            and evaluated_at > preparation.evidence_valid_until
        ):
            blocked.append("PREPARATION_EVIDENCE_EXPIRED")

        if evaluated_at - prepared_at > max_age:
            blocked.append("PREPARATION_EXPIRED")

        record_result_id = None
        target_result_id = None
        active_result_id = None
        revision_result_id = None

        # This observational boundary does not permit journal
        # advancement, reintegration, or trust restoration.
        if record_result is None:
            missing.append("RESULT_RECORD_MISSING")
        else:
            record_result_id = remediation_record_fingerprint(
                record_result
            )

            if record_result_id != preparation.remediation_record_id:
                blocked.append("REMEDIATION_RECORD_CHANGED")

        if target_result is None:
            missing.append("TARGET_RESULT_MISSING")
        else:
            target_result = replace(target_result)

            target_result_id = component_snapshot_fingerprint(
                target_result
            )

            if target_result_id != preparation.target_fingerprint:
                blocked.append("TARGET_SNAPSHOT_CHANGED")

            if target_result.role is not ComponentRole.STANDBY:
                blocked.append("TARGET_ROLE_CHANGED")

            if target_result.status not in (
                ComponentStatus.FENCED,
                ComponentStatus.COMPROMISED,
            ):
                blocked.append("QUARANTINE_NOT_PRESERVED")

            if target_result.config_verified is not False:
                blocked.append("PREMATURE_TRUST_RESTORATION")

        if active_result is None:
            missing.append("ACTIVE_RESULT_MISSING")
        else:
            active_result_id = component_snapshot_fingerprint(
                replace(active_result)
            )

            if active_result_id != preparation.active_fingerprint:
                blocked.append("ACTIVE_SNAPSHOT_CHANGED")

        if revision_result is None:
            missing.append("RESULT_REVISION_MISSING")
        else:
            revision_result_id = revision_result.revision_id

            if revision_result_id != preparation.revision_id:
                blocked.append("STRATEGY_REVISION_CHANGED")

        if post_health is None:
            missing.append("POST_HEALTH_MISSING")
        else:
            if post_health.component_id != record.component_id:
                blocked.append("POST_HEALTH_COMPONENT_MISMATCH")

            if post_health.evaluated_at < prepared_at:
                blocked.append("POST_HEALTH_PRECEDES_PREPARATION")

            if post_health.evaluated_at > evaluated_at:
                blocked.append("FUTURE_POST_HEALTH_ASSESSMENT")

            health_age = min(
                max_age,
                policy.max_evidence_age,
                post_health.max_age,
            )

            if (
                evaluated_at - post_health.evaluated_at
                > health_age
            ):
                missing.append("STALE_POST_HEALTH_ASSESSMENT")

            if not post_health.complete:
                missing.append("POST_HEALTH_INCOMPLETE")

            for observation in post_health.observations:
                if observation.observer_id != expected_verifier_id:
                    blocked.append("POST_HEALTH_VERIFIER_MISMATCH")

                if observation.observed_at < prepared_at:
                    blocked.append("POST_OBSERVATION_PRECEDES_PREPARATION")

                if observation.observed_at > evaluated_at:
                    blocked.append("FUTURE_POST_HEALTH_OBSERVATION")
                    continue

                state = observation.effective_state(
                    evaluated_at,
                    health_age,
                )

                if state in (
                    HealthState.DEGRADED,
                    HealthState.UNAVAILABLE,
                ):
                    blocked.append("POST_HEALTH_UNHEALTHY")

                elif state is not HealthState.HEALTHY:
                    missing.append("POST_HEALTH_INCONCLUSIVE")

        if verification_evidence is None:
            missing.append("VERIFICATION_EVIDENCE_MISSING")
        else:
            evidence = verification_evidence

            for actual, expected, reason in (
                (
                    evidence.preparation_id,
                    preparation.preparation_id,
                    "PREPARATION_BINDING_MISMATCH",
                ),
                (
                    evidence.remediation_id,
                    record.remediation_id,
                    "REMEDIATION_ID_MISMATCH",
                ),
                (
                    evidence.verification_id,
                    expected_verification_id,
                    "VERIFICATION_ID_MISMATCH",
                ),
                (
                    evidence.verifier_id,
                    expected_verifier_id,
                    "VERIFIER_ID_MISMATCH",
                ),
                (
                    evidence.configuration_digest,
                    preparation.expected_configuration_digest,
                    "RESULT_CONFIGURATION_MISMATCH",
                ),
                (
                    evidence.revision_id,
                    preparation.revision_id,
                    "VERIFICATION_REVISION_MISMATCH",
                ),
            ):
                if actual != expected:
                    blocked.append(reason)

            for actual, expected, reason in (
                (
                    record_result_id,
                    evidence.remediation_record_id,
                    "RESULT_RECORD_BINDING_MISMATCH",
                ),
                (
                    target_result_id,
                    evidence.target_result_fingerprint,
                    "TARGET_RESULT_BINDING_MISMATCH",
                ),
                (
                    active_result_id,
                    evidence.active_result_fingerprint,
                    "ACTIVE_RESULT_BINDING_MISMATCH",
                ),
            ):
                if actual is not None and actual != expected:
                    blocked.append(reason)

            if evidence.observed_at < prepared_at:
                blocked.append("VERIFICATION_EVIDENCE_PRECEDES_PREPARATION")

            if evidence.observed_at > evaluated_at:
                blocked.append("FUTURE_VERIFICATION_EVIDENCE")

            elif (
                evaluated_at - evidence.observed_at
                > min(max_age, policy.max_evidence_age)
            ):
                blocked.append("STALE_VERIFICATION_EVIDENCE")

            if post_health is not None:
                if (
                    evidence.post_health_assessment_id
                    != post_health.assessment_id
                ):
                    blocked.append("POST_HEALTH_BINDING_MISMATCH")

                if post_health.evaluated_at > evidence.observed_at:
                    blocked.append("POST_HEALTH_EVIDENCE_ORDER_MISMATCH")

            for name in VERIFICATION_CHECKS:
                value = getattr(evidence, name)

                if value is False:
                    blocked.append(name.upper() + "_FALSE")

                elif value is None:
                    missing.append(name.upper() + "_UNKNOWN")

        if blocked:
            state = RemediationCoordinationState.BLOCKED
        elif missing:
            state = RemediationCoordinationState.INDETERMINATE
        else:
            state = RemediationCoordinationState.VERIFIED_CONSISTENT

        return RemediationVerificationAssessment(
            state=state,
            preparation_id=preparation.preparation_id,
            evidence_id=(
                verification_evidence.evidence_id
                if verification_evidence is not None else None
            ),
            post_health_assessment_id=(
                post_health.assessment_id
                if post_health is not None else None
            ),
            expected_verifier_id=expected_verifier_id,
            expected_verification_id=expected_verification_id,
            evaluated_at=evaluated_at,
            reasons=tuple(dict.fromkeys(blocked + missing)),
        )
