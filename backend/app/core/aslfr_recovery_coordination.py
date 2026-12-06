"""Non-executing Layer 1 ASLFR recovery coordination contracts."""

from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from enum import Enum

from backend.app.core.aslfr_engine import ASLFREngine
from backend.app.core.component_manager import (
    ComponentManager,
    ComponentStatus,
    SecurityComponent,
)
from backend.app.core.aslfr_failure_evidence import (
    MAX_GENERATION,
    MAX_EVIDENCE_AGE,
    component_snapshot_fingerprint,
)
from backend.app.core.aslfr_replacement_safeguards import (
    ReplacementSafeguardService,
    ReplacementState,
)
from backend.app.models.threat_models import (
    fingerprint,
    normalize_timestamp,
    validate_digest,
    validate_identifier,
)


VERIFICATION_ASSERTIONS = (
    "journal_record_consistent",
    "durable_transition_reported",
    "ownership_release_reported",
    "replacement_health_verified",
    "replacement_configuration_verified",
    "active_participation_excluded",
    "independent_verification_reported",
)

FENCING_ASSERTIONS = (
    "fencing_preserved",
    "compromised_trust_invalidated",
)


class RecoveryCoordinationState(str, Enum):
    BLOCKED = "BLOCKED"
    INDETERMINATE = "INDETERMINATE"
    PREPARED = "PREPARED"
    VERIFIED_CONSISTENT = "VERIFIED_CONSISTENT"


def _validate_age(max_age):
    if (
        type(max_age) is not timedelta
        or max_age <= timedelta(0)
        or max_age > MAX_EVIDENCE_AGE
    ):
        raise ValueError("Invalid coordination evidence lifetime.")


def _expected_transition(active, standby):
    active_result, standby_result = (
        ASLFREngine._build_recovery_candidates(
            active, standby, promote=True,
        )
    )

    results = []

    for before, after in (
        (active, active_result),
        (standby, standby_result),
    ):
        changed = (
            before.role != after.role
            or before.status != after.status
            or before.standby_for != after.standby_for
            or before.config_verified != after.config_verified
        )

        generation = (
            before.component_generation + int(changed)
        )

        if generation > MAX_GENERATION:
            raise OverflowError("Recovery generation exhausted.")

        result = replace(
            after,
            component_generation=generation,
        )

        ComponentManager._validate_component(result)

        results.append(result)

    if results[1].component_generation >= MAX_GENERATION:
        raise OverflowError(
            "Replacement generation would be exhausted."
        )

    return tuple(results)


@dataclass(frozen=True, slots=True)
class RecoveryPreparation:
    state: RecoveryCoordinationState
    active_component_id: str
    standby_component_id: str
    active_fingerprint: str
    standby_fingerprint: str
    replacement_assessment_id: str
    expected_active_fingerprint: str | None
    expected_standby_fingerprint: str | None
    prepared_at: datetime
    evidence_valid_until: datetime | None
    expected_observer_id: str
    max_age: timedelta
    fencing_required: bool
    reasons: tuple[str, ...]

    @property
    def preparation_id(self):
        return fingerprint(
            b"VYURAX:ASLFR:COORDINATION:PREPARATION:V1",
            {
                "state": self.state.value,
                "active_component_id": self.active_component_id,
                "standby_component_id": self.standby_component_id,
                "active_fingerprint": self.active_fingerprint,
                "standby_fingerprint": self.standby_fingerprint,
                "replacement_assessment_id":
                    self.replacement_assessment_id,
                "expected_active_fingerprint":
                    self.expected_active_fingerprint,
                "expected_standby_fingerprint":
                    self.expected_standby_fingerprint,
                "prepared_at": self.prepared_at.isoformat(),
                "evidence_valid_until": (
                    self.evidence_valid_until.isoformat()
                    if self.evidence_valid_until is not None
                    else None
                ),
                "expected_observer_id": self.expected_observer_id,
                "max_age_microseconds":
                    self.max_age // timedelta(microseconds=1),
                "fencing_required": self.fencing_required,
                "reasons": self.reasons,
            },
        )

    @property
    def recovery_authorized(self):
        return False

    @property
    def automatic_recovery_authorized(self):
        return False

    @property
    def component_mutation_authorized(self):
        return False

    @property
    def durable_preparation_established(self):
        return False


@dataclass(frozen=True, slots=True)
class RecoveryVerificationEvidence:
    preparation_id: str
    recovery_id: str
    verifier_id: str
    observed_at: datetime
    journal_digest: str
    journal_state: str
    active_result_fingerprint: str
    standby_result_fingerprint: str
    record_digest: str

    journal_record_consistent: bool | None = None
    durable_transition_reported: bool | None = None
    ownership_release_reported: bool | None = None
    replacement_health_verified: bool | None = None
    replacement_configuration_verified: bool | None = None
    active_participation_excluded: bool | None = None
    independent_verification_reported: bool | None = None
    fencing_preserved: bool | None = None
    compromised_trust_invalidated: bool | None = None

    def __post_init__(self):
        for name in (
            "preparation_id",
            "journal_digest",
            "active_result_fingerprint",
            "standby_result_fingerprint",
            "record_digest",
        ):
            validate_digest(getattr(self, name))

        validate_identifier(self.recovery_id)
        validate_identifier(self.verifier_id)

        object.__setattr__(
            self,
            "observed_at",
            normalize_timestamp(self.observed_at),
        )

        if (
            type(self.journal_state) is not str
            or self.journal_state not in (
                "PREPARED",
                "COMPLETED",
                "ABORTED",
                "REQUIRES_RECONCILIATION",
            )
        ):
            raise ValueError("Invalid recovery journal state.")

        for name in (
            *VERIFICATION_ASSERTIONS,
            *FENCING_ASSERTIONS,
        ):
            value = getattr(self, name)

            if value is not None and type(value) is not bool:
                raise TypeError(
                    f"Invalid verification assertion: {name}"
                )

    def payload(self):
        return {
            "preparation_id": self.preparation_id,
            "recovery_id": self.recovery_id,
            "verifier_id": self.verifier_id,
            "observed_at": self.observed_at.isoformat(),
            "journal_digest": self.journal_digest,
            "journal_state": self.journal_state,
            "active_result_fingerprint":
                self.active_result_fingerprint,
            "standby_result_fingerprint":
                self.standby_result_fingerprint,
            "record_digest": self.record_digest,
            **{
                name: getattr(self, name)
                for name in (
                    *VERIFICATION_ASSERTIONS,
                    *FENCING_ASSERTIONS,
                )
            },
        }

    @property
    def evidence_id(self):
        return fingerprint(
            b"VYURAX:ASLFR:COORDINATION:VERIFICATION:V1",
            self.payload(),
        )


@dataclass(frozen=True, slots=True)
class RecoveryVerificationAssessment:
    state: RecoveryCoordinationState
    preparation_id: str
    evidence_id: str | None
    recovery_id: str | None
    expected_verifier_id: str
    active_result_fingerprint: str | None
    standby_result_fingerprint: str | None
    evaluated_at: datetime
    reasons: tuple[str, ...]

    @property
    def assessment_id(self):
        return fingerprint(
            b"VYURAX:ASLFR:COORDINATION:ASSESSMENT:V1",
            {
                "state": self.state.value,
                "preparation_id": self.preparation_id,
                "evidence_id": self.evidence_id,
                "recovery_id": self.recovery_id,
                "expected_verifier_id": self.expected_verifier_id,
                "active_result_fingerprint":
                    self.active_result_fingerprint,
                "standby_result_fingerprint":
                    self.standby_result_fingerprint,
                "evaluated_at": self.evaluated_at.isoformat(),
                "reasons": self.reasons,
            },
        )

    @property
    def operational_evidence_authenticated(self):
        return False

    @property
    def durable_commit_verified(self):
        return False

    @property
    def durable_ownership_verified(self):
        return False

    @property
    def independent_verifier_authenticated(self):
        return False

    @property
    def actual_fencing_verified(self):
        return False

    @property
    def operational_recovery_completed(self):
        return False

    @property
    def recovery_authorized(self):
        return False

    @property
    def automatic_recovery_authorized(self):
        return False

    @property
    def component_mutation_authorized(self):
        return False


class RecoveryCoordinationService:
    @staticmethod
    def prepare(
        active,
        standby,
        failure_evidence,
        active_health,
        standby_health,
        replacement_evidence,
        *,
        expected_observer_id,
        prepared_at,
        max_age,
    ):
        prepared_at = normalize_timestamp(prepared_at)

        validate_identifier(expected_observer_id)
        _validate_age(max_age)

        if (
            type(active) is not SecurityComponent
            or type(standby) is not SecurityComponent
        ):
            raise TypeError("Invalid recovery component snapshots.")

        active = replace(active)
        standby = replace(standby)

        replacement = ReplacementSafeguardService.assess(
            active,
            standby,
            failure_evidence,
            active_health,
            standby_health,
            replacement_evidence,
            expected_observer_id=expected_observer_id,
            evaluated_at=prepared_at,
            max_age=max_age,
        )

        reasons = list(replacement.reasons)
        expected_active = None
        expected_standby = None
        valid_until = None

        if replacement.state is ReplacementState.BLOCKED:
            state = RecoveryCoordinationState.BLOCKED

        elif (
            replacement.state
            is not ReplacementState.EVIDENCE_CONSISTENT
        ):
            state = RecoveryCoordinationState.INDETERMINATE

        else:
            try:
                first, second = _expected_transition(
                    active, standby,
                )

                expected_active = component_snapshot_fingerprint(
                    first
                )

                expected_standby = component_snapshot_fingerprint(
                    second
                )

                # Bind the preparation lifetime to the oldest
                # underlying observation, not only the plan time.
                timestamps = [
                    prepared_at,
                    failure_evidence.observed_at,
                    replacement_evidence.observed_at,
                    active_health.evaluated_at,
                    standby_health.evaluated_at,
                    *(
                        item.observed_at
                        for item in active_health.observations
                    ),
                    *(
                        item.observed_at
                        for item in standby_health.observations
                    ),
                ]

                valid_until = min(timestamps) + max_age

                state = RecoveryCoordinationState.PREPARED

            except (ValueError, OverflowError):
                state = RecoveryCoordinationState.BLOCKED
                reasons.append("EXPECTED_TRANSITION_INVALID")
                expected_active = None
                expected_standby = None
                valid_until = None

        return RecoveryPreparation(
            state=state,
            active_component_id=active.component_id,
            standby_component_id=standby.component_id,
            active_fingerprint=component_snapshot_fingerprint(active),
            standby_fingerprint=component_snapshot_fingerprint(standby),
            replacement_assessment_id=replacement.assessment_id,
            expected_active_fingerprint=expected_active,
            expected_standby_fingerprint=expected_standby,
            prepared_at=prepared_at,
            evidence_valid_until=valid_until,
            expected_observer_id=expected_observer_id,
            max_age=max_age,
            fencing_required=replacement.fencing_required,
            reasons=tuple(dict.fromkeys(reasons)),
        )

    @staticmethod
    def verify(
        active,
        standby,
        failure_evidence,
        active_health,
        standby_health,
        replacement_evidence,
        active_result,
        standby_result,
        verification_evidence,
        *,
        expected_observer_id,
        expected_verifier_id,
        expected_recovery_id,
        prepared_at,
        evaluated_at,
        max_age,
    ):
        prepared_at = normalize_timestamp(prepared_at)
        evaluated_at = normalize_timestamp(evaluated_at)

        validate_identifier(expected_observer_id)
        validate_identifier(expected_verifier_id)
        validate_identifier(expected_recovery_id)
        _validate_age(max_age)

        if (
            verification_evidence is not None
            and type(verification_evidence)
                is not RecoveryVerificationEvidence
        ):
            raise TypeError("Invalid recovery verification evidence.")

        for result in (active_result, standby_result):
            if (
                result is not None
                and type(result) is not SecurityComponent
            ):
                raise TypeError("Invalid resulting component snapshot.")

        # Never trust a caller-supplied preparation result.
        preparation = RecoveryCoordinationService.prepare(
            active,
            standby,
            failure_evidence,
            active_health,
            standby_health,
            replacement_evidence,
            expected_observer_id=expected_observer_id,
            prepared_at=prepared_at,
            max_age=max_age,
        )

        blocked = []
        missing = []

        if preparation.state is RecoveryCoordinationState.BLOCKED:
            blocked.append("RECOVERY_PREPARATION_BLOCKED")

        elif preparation.state is not RecoveryCoordinationState.PREPARED:
            missing.append("RECOVERY_PREPARATION_INDETERMINATE")

        if expected_observer_id == expected_verifier_id:
            blocked.append("VERIFIER_OBSERVER_COLLISION")

        if evaluated_at < prepared_at:
            blocked.append("VERIFICATION_PRECEDES_PREPARATION")

        elif evaluated_at - prepared_at > max_age:
            blocked.append("PREPARATION_EXPIRED")

        if (
            preparation.evidence_valid_until is not None
            and evaluated_at > preparation.evidence_valid_until
        ):
            blocked.append("UNDERLYING_EVIDENCE_EXPIRED")

        result_fingerprints = []

        for label, result, expected in (
            (
                "ACTIVE",
                active_result,
                preparation.expected_active_fingerprint,
            ),
            (
                "STANDBY",
                standby_result,
                preparation.expected_standby_fingerprint,
            ),
        ):
            actual = None

            if result is None:
                missing.append(label + "_RESULT_MISSING")

            else:
                actual = component_snapshot_fingerprint(
                    replace(result)
                )

                if expected is not None and actual != expected:
                    blocked.append(label + "_RESULT_MISMATCH")

            result_fingerprints.append(actual)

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
                    evidence.verifier_id,
                    expected_verifier_id,
                    "VERIFIER_ID_MISMATCH",
                ),
                (
                    evidence.recovery_id,
                    expected_recovery_id,
                    "RECOVERY_ID_MISMATCH",
                ),
            ):
                if actual != expected:
                    blocked.append(reason)

            if evidence.observed_at < prepared_at:
                blocked.append("EVIDENCE_PRECEDES_PREPARATION")

            if evidence.observed_at > evaluated_at:
                blocked.append("FUTURE_VERIFICATION_EVIDENCE")

            elif evaluated_at - evidence.observed_at > max_age:
                blocked.append("STALE_VERIFICATION_EVIDENCE")

            if evidence.journal_state != "COMPLETED":
                blocked.append("JOURNAL_NOT_COMPLETED")

            for label, actual, supplied in (
                (
                    "ACTIVE",
                    result_fingerprints[0],
                    evidence.active_result_fingerprint,
                ),
                (
                    "STANDBY",
                    result_fingerprints[1],
                    evidence.standby_result_fingerprint,
                ),
            ):
                if actual is not None and actual != supplied:
                    blocked.append(
                        label + "_RESULT_BINDING_MISMATCH"
                    )

            for name in VERIFICATION_ASSERTIONS:
                value = getattr(evidence, name)

                if value is False:
                    blocked.append(name.upper() + "_FALSE")

                elif value is None:
                    missing.append(name.upper() + "_UNKNOWN")

            for name in FENCING_ASSERTIONS:
                value = getattr(evidence, name)

                if value is False:
                    blocked.append(name.upper() + "_FALSE")

                elif preparation.fencing_required and value is None:
                    missing.append(name.upper() + "_UNKNOWN")

        if blocked:
            state = RecoveryCoordinationState.BLOCKED

        elif missing:
            state = RecoveryCoordinationState.INDETERMINATE

        else:
            state = RecoveryCoordinationState.VERIFIED_CONSISTENT

        return RecoveryVerificationAssessment(
            state=state,
            preparation_id=preparation.preparation_id,
            evidence_id=(
                verification_evidence.evidence_id
                if verification_evidence is not None
                else None
            ),
            recovery_id=(
                verification_evidence.recovery_id
                if verification_evidence is not None
                else None
            ),
            expected_verifier_id=expected_verifier_id,
            active_result_fingerprint=result_fingerprints[0],
            standby_result_fingerprint=result_fingerprints[1],
            evaluated_at=evaluated_at,
            reasons=tuple(dict.fromkeys(blocked + missing)),
        )
