"""Non-executing Layer 1 ACRR remediation safeguards."""

from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from enum import Enum

from backend.app.core.acrr_remediation_evidence import (
    RemediationEligibilityService,
    RemediationEligibilityState,
    MAX_GENERATION,
    MAX_EVIDENCE_AGE,
)

from backend.app.core.cadr_strategy_evidence import (
    StrategyRevisionSnapshot,
)

from backend.app.models.threat_models import (
    fingerprint,
    normalize_timestamp,
    validate_digest,
    validate_identifier,
    validate_integer,
)


REQUIRED_CHECKS = (
    "policy_reference_verified",
    "durable_revision_consistent_reported",
    "ownership_inventory_complete_reported",
    "journal_consistent_reported",
    "target_scope_verified_reported",
    "quarantine_preserved_reported",
    "rollback_available_reported",
    "execution_boundary_verified_reported",
)


class RemediationSafeguardState(str, Enum):
    BLOCKED = "BLOCKED"
    INDETERMINATE = "INDETERMINATE"
    EVIDENCE_CONSISTENT = "EVIDENCE_CONSISTENT"


@dataclass(frozen=True, slots=True)
class RemediationPolicyReference:
    formation: str
    layer_id: int
    policy_version: str
    configuration_digest: str
    remediation_permitted: bool
    max_evidence_age: timedelta

    def __post_init__(self):
        if (
            type(self.formation) is not str
            or self.formation not in ("primary", "secondary")
        ):
            raise ValueError("Invalid formation.")

        validate_integer(self.layer_id, 1, 1)
        validate_identifier(self.policy_version)
        validate_digest(self.configuration_digest)

        if type(self.remediation_permitted) is not bool:
            raise TypeError("Invalid remediation policy decision.")

        if (
            type(self.max_evidence_age) is not timedelta
            or self.max_evidence_age <= timedelta(0)
            or self.max_evidence_age > MAX_EVIDENCE_AGE
        ):
            raise ValueError("Invalid policy evidence lifetime.")

    @property
    def policy_id(self):
        return fingerprint(
            b"VYURAX:ACRR:POLICY:REFERENCE:V1",
            {
                "formation": self.formation,
                "layer_id": self.layer_id,
                "policy_version": self.policy_version,
                "configuration_digest":
                    self.configuration_digest,
                "remediation_permitted":
                    self.remediation_permitted,
                "max_evidence_age_microseconds":
                    self.max_evidence_age
                    // timedelta(microseconds=1),
            },
        )


@dataclass(frozen=True, slots=True)
class RemediationOwnershipObservation:
    formation: str
    layer_id: int
    observed_at: datetime
    remediation_owner_id: str | None
    aslfr_conflict: bool | None
    cadr_conflict: bool | None
    other_acrr_conflict: bool | None
    inventory_complete: bool | None
    record_digest: str

    def __post_init__(self):
        if (
            type(self.formation) is not str
            or self.formation not in ("primary", "secondary")
        ):
            raise ValueError("Invalid ownership formation.")

        validate_integer(self.layer_id, 1, 1)
        validate_digest(self.record_digest)

        if self.remediation_owner_id is not None:
            validate_identifier(self.remediation_owner_id)

        object.__setattr__(
            self,
            "observed_at",
            normalize_timestamp(self.observed_at),
        )

        for name in (
            "aslfr_conflict",
            "cadr_conflict",
            "other_acrr_conflict",
            "inventory_complete",
        ):
            value = getattr(self, name)

            if value is not None and type(value) is not bool:
                raise TypeError(
                    f"Invalid ownership assertion: {name}"
                )

    @property
    def observation_id(self):
        return fingerprint(
            b"VYURAX:ACRR:OWNERSHIP:OBSERVATION:V1",
            {
                "formation": self.formation,
                "layer_id": self.layer_id,
                "observed_at": self.observed_at.isoformat(),
                "remediation_owner_id":
                    self.remediation_owner_id,
                "aslfr_conflict": self.aslfr_conflict,
                "cadr_conflict": self.cadr_conflict,
                "other_acrr_conflict":
                    self.other_acrr_conflict,
                "inventory_complete": self.inventory_complete,
                "record_digest": self.record_digest,
            },
        )


@dataclass(frozen=True, slots=True)
class RemediationSafeguardEvidence:
    eligibility_assessment_id: str
    policy_id: str
    revision_id: str
    ownership_observation_id: str
    observer_id: str
    observed_at: datetime
    record_digest: str

    policy_reference_verified: bool | None = None
    durable_revision_consistent_reported: bool | None = None
    ownership_inventory_complete_reported: bool | None = None
    journal_consistent_reported: bool | None = None
    target_scope_verified_reported: bool | None = None
    quarantine_preserved_reported: bool | None = None
    rollback_available_reported: bool | None = None
    execution_boundary_verified_reported: bool | None = None

    def __post_init__(self):
        for name in (
            "eligibility_assessment_id",
            "policy_id",
            "revision_id",
            "ownership_observation_id",
            "record_digest",
        ):
            validate_digest(getattr(self, name))

        validate_identifier(self.observer_id)

        object.__setattr__(
            self,
            "observed_at",
            normalize_timestamp(self.observed_at),
        )

        for name in REQUIRED_CHECKS:
            value = getattr(self, name)

            if value is not None and type(value) is not bool:
                raise TypeError(
                    f"Invalid safeguard assertion: {name}"
                )

    @property
    def evidence_id(self):
        return fingerprint(
            b"VYURAX:ACRR:SAFEGUARD:EVIDENCE:V1",
            {
                "eligibility_assessment_id":
                    self.eligibility_assessment_id,
                "policy_id": self.policy_id,
                "revision_id": self.revision_id,
                "ownership_observation_id":
                    self.ownership_observation_id,
                "observer_id": self.observer_id,
                "observed_at": self.observed_at.isoformat(),
                "record_digest": self.record_digest,
                **{
                    name: getattr(self, name)
                    for name in REQUIRED_CHECKS
                },
            },
        )


@dataclass(frozen=True, slots=True)
class RemediationSafeguardAssessment:
    state: RemediationSafeguardState
    eligibility_assessment_id: str
    policy_id: str
    revision_id: str
    ownership_observation_id: str | None
    evidence_id: str | None
    evaluated_at: datetime
    evidence_valid_until: datetime | None
    reasons: tuple[str, ...]

    @property
    def assessment_id(self):
        return fingerprint(
            b"VYURAX:ACRR:SAFEGUARD:ASSESSMENT:V1",
            {
                "state": self.state.value,
                "eligibility_assessment_id":
                    self.eligibility_assessment_id,
                "policy_id": self.policy_id,
                "revision_id": self.revision_id,
                "ownership_observation_id":
                    self.ownership_observation_id,
                "evidence_id": self.evidence_id,
                "evaluated_at": self.evaluated_at.isoformat(),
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
    def durable_ownership_verified(self):
        return False

    @property
    def durable_revision_verified(self):
        return False

    @property
    def ownership_reserved(self):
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


class RemediationSafeguardService:
    @staticmethod
    def assess(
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
        evaluated_at,
        max_age,
    ):
        if type(policy) is not RemediationPolicyReference:
            raise TypeError("Invalid remediation policy.")

        if type(revision) is not StrategyRevisionSnapshot:
            raise TypeError("Invalid strategy revision.")

        if (
            ownership is not None
            and type(ownership)
                is not RemediationOwnershipObservation
        ):
            raise TypeError("Invalid ownership observation.")

        if (
            safeguard_evidence is not None
            and type(safeguard_evidence)
                is not RemediationSafeguardEvidence
        ):
            raise TypeError("Invalid safeguard evidence.")

        if (
            type(max_age) is not timedelta
            or max_age <= timedelta(0)
            or max_age > MAX_EVIDENCE_AGE
        ):
            raise ValueError("Invalid safeguard evidence lifetime.")

        evaluated_at = normalize_timestamp(evaluated_at)
        validate_identifier(expected_observer_id)

        effective_age = min(
            max_age,
            policy.max_evidence_age,
        )

        eligibility = RemediationEligibilityService.assess(
            record,
            component,
            active_component,
            health,
            operational_evidence,
            expected_strategy_generation=
                revision.strategy_generation,
            expected_configuration_digest=
                policy.configuration_digest,
            expected_policy_reference_digest=
                policy.policy_id,
            expected_policy_version=
                policy.policy_version,
            expected_observer_id=
                expected_observer_id,
            evaluated_at=evaluated_at,
            max_age=effective_age,
        )

        blocked = []
        missing = []
        expiries = []

        if eligibility.state is RemediationEligibilityState.BLOCKED:
            blocked.append("ELIGIBILITY_BLOCKED")

        elif (
            eligibility.state
            is not RemediationEligibilityState.EVIDENCE_CONSISTENT
        ):
            missing.append("ELIGIBILITY_INDETERMINATE")

        if eligibility.evidence_valid_until is not None:
            expiries.append(
                eligibility.evidence_valid_until
            )

        if not policy.remediation_permitted:
            blocked.append("POLICY_PROHIBITS_REMEDIATION")

        if (
            policy.formation != record.formation
            or policy.layer_id != record.layer_id
        ):
            blocked.append("POLICY_SCOPE_MISMATCH")

        if (
            revision.formation != record.formation
            or revision.layer_id != record.layer_id
        ):
            blocked.append("REVISION_SCOPE_MISMATCH")

        if not revision.active_strategy_id:
            missing.append("ACTIVE_STRATEGY_UNESTABLISHED")

        if revision.configuration_digest is None:
            missing.append("STRATEGY_CONFIGURATION_UNKNOWN")

        if revision.updated_at > evaluated_at:
            blocked.append("FUTURE_STRATEGY_REVISION")

        if (
            operational_evidence is not None
            and revision.updated_at
                > operational_evidence.observed_at
        ):
            blocked.append("REVISION_POSTDATES_EVIDENCE")

        if ownership is None:
            missing.append("OWNERSHIP_OBSERVATION_MISSING")

        else:
            if (
                ownership.formation != record.formation
                or ownership.layer_id != record.layer_id
            ):
                blocked.append("OWNERSHIP_SCOPE_MISMATCH")

            if ownership.observed_at > evaluated_at:
                blocked.append("FUTURE_OWNERSHIP_OBSERVATION")

            elif (
                evaluated_at - ownership.observed_at
                > effective_age
            ):
                blocked.append("STALE_OWNERSHIP_OBSERVATION")

            expiries.append(
                ownership.observed_at + effective_age
            )

            if ownership.remediation_owner_id is None:
                missing.append("REMEDIATION_OWNERSHIP_UNKNOWN")

            elif (
                ownership.remediation_owner_id
                != record.remediation_id
            ):
                blocked.append("REMEDIATION_OWNER_MISMATCH")

            for name in (
                "aslfr_conflict",
                "cadr_conflict",
                "other_acrr_conflict",
            ):
                value = getattr(ownership, name)

                if value is True:
                    blocked.append(name.upper())

                elif value is None:
                    missing.append(name.upper() + "_UNKNOWN")

            if ownership.inventory_complete is not True:
                missing.append("OWNERSHIP_INVENTORY_INCOMPLETE")

        if safeguard_evidence is None:
            missing.append("SAFEGUARD_EVIDENCE_MISSING")

        else:
            evidence = safeguard_evidence

            for actual, expected, reason in (
                (
                    evidence.eligibility_assessment_id,
                    eligibility.assessment_id,
                    "ELIGIBILITY_BINDING_MISMATCH",
                ),
                (
                    evidence.policy_id,
                    policy.policy_id,
                    "POLICY_BINDING_MISMATCH",
                ),
                (
                    evidence.revision_id,
                    revision.revision_id,
                    "REVISION_BINDING_MISMATCH",
                ),
                (
                    evidence.observer_id,
                    expected_observer_id,
                    "SAFEGUARD_OBSERVER_MISMATCH",
                ),
            ):
                if actual != expected:
                    blocked.append(reason)

            if ownership is not None:
                if (
                    evidence.ownership_observation_id
                    != ownership.observation_id
                ):
                    blocked.append("OWNERSHIP_BINDING_MISMATCH")

                if ownership.observed_at > evidence.observed_at:
                    blocked.append("OWNERSHIP_EVIDENCE_ORDER_MISMATCH")

            if (
                operational_evidence is not None
                and operational_evidence.observed_at
                    > evidence.observed_at
            ):
                blocked.append("OPERATIONAL_EVIDENCE_ORDER_MISMATCH")

            if revision.updated_at > evidence.observed_at:
                blocked.append("REVISION_EVIDENCE_ORDER_MISMATCH")

            if evidence.observed_at > evaluated_at:
                blocked.append("FUTURE_SAFEGUARD_EVIDENCE")

            elif (
                evaluated_at - evidence.observed_at
                > effective_age
            ):
                blocked.append("STALE_SAFEGUARD_EVIDENCE")

            expiries.append(
                evidence.observed_at + effective_age
            )

            for name in REQUIRED_CHECKS:
                value = getattr(evidence, name)

                if value is False:
                    blocked.append(name.upper() + "_FALSE")

                elif value is None:
                    missing.append(name.upper() + "_UNKNOWN")

        if blocked:
            state = RemediationSafeguardState.BLOCKED

        elif missing:
            state = RemediationSafeguardState.INDETERMINATE

        else:
            state = RemediationSafeguardState.EVIDENCE_CONSISTENT

        return RemediationSafeguardAssessment(
            state=state,
            eligibility_assessment_id=
                eligibility.assessment_id,
            policy_id=policy.policy_id,
            revision_id=revision.revision_id,
            ownership_observation_id=(
                ownership.observation_id
                if ownership is not None else None
            ),
            evidence_id=(
                safeguard_evidence.evidence_id
                if safeguard_evidence is not None else None
            ),
            evaluated_at=evaluated_at,
            evidence_valid_until=(
                min(expiries)
                if state is
                    RemediationSafeguardState.EVIDENCE_CONSISTENT
                and expiries
                else None
            ),
            reasons=tuple(dict.fromkeys(blocked + missing)),
        )
