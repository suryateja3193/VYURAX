"""Offline Layer 2 access-control reference contracts.

A current reference is not an operational authorization.
This module does not execute or install enforcement rules.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import StrEnum

from backend.app.core.layer2_zones import (
    Formation,
    ReferenceDecision,
    component_matches_zone,
    get_security_zone,
    reference_decision,
)

from backend.app.core.layer2_membership import (
    MembershipVerificationState,
)


ACCESS_POLICY_SCHEMA_VERSION = 1
MAX_ACCESS_REFERENCE_LENGTH = 256
MAX_POLICY_REVISION = 2**63 - 1
MAX_REFERENCE_VALIDITY = timedelta(days=1)


class AccessAction(StrEnum):
    CONNECT = "CONNECT"
    READ = "READ"
    WRITE = "WRITE"
    ADMINISTER = "ADMINISTER"
    TRANSFER = "TRANSFER"
    EXECUTE = "EXECUTE"


class AccessPolicyState(StrEnum):
    CURRENT_REFERENCE = "CURRENT_REFERENCE"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    STALE = "STALE"
    CONFLICTING = "CONFLICTING"
    REJECTED = "REJECTED"


def _reference(value, field):
    if (
        type(value) is not str
        or not 1 <= len(value) <= MAX_ACCESS_REFERENCE_LENGTH
        or any(not 33 <= ord(character) <= 126 for character in value)
    ):
        raise ValueError(f"Invalid {field}")

    return value


def _revision(value, field):
    if (
        type(value) is not int
        or not 1 <= value <= MAX_POLICY_REVISION
    ):
        raise ValueError(f"Invalid {field}")

    return value


def _timestamp(value, field):
    if (
        not isinstance(value, datetime)
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError(f"Invalid {field}")

    return value.astimezone(timezone.utc)


def _enum(value, expected, field):
    if type(value) is not expected:
        raise ValueError(f"Invalid {field}")

    return value


def _deny_authority(value):
    if value is not False:
        raise ValueError("Operational authority is prohibited")


@dataclass(frozen=True, slots=True)
class AccessEndpoint:
    formation: Formation
    zone_id: str
    component_id: str
    resource_id: str

    def __post_init__(self):
        _enum(self.formation, Formation, "formation")

        for field in ("zone_id", "component_id", "resource_id"):
            _reference(getattr(self, field), field)

        try:
            zone = get_security_zone(self.zone_id)
            matches = component_matches_zone(
                self.component_id,
                self.zone_id,
            )
        except (ValueError, KeyError, TypeError) as error:
            raise ValueError("Unknown endpoint binding") from error

        if (
            zone is None
            or zone.formation != self.formation
            or matches is not True
        ):
            raise ValueError("Endpoint formation binding mismatch")

    @property
    def resource_ownership_verified(self):
        return False


@dataclass(frozen=True, slots=True)
class AccessRequest:
    request_id: str
    principal_id: str
    source: AccessEndpoint
    destination: AccessEndpoint
    action: AccessAction
    requested_at: datetime
    evidence_reference: str
    schema_version: int = ACCESS_POLICY_SCHEMA_VERSION
    execution_authorized: bool = False

    def __post_init__(self):
        for field in (
            "request_id", "principal_id", "evidence_reference",
        ):
            _reference(getattr(self, field), field)

        if (
            type(self.source) is not AccessEndpoint
            or type(self.destination) is not AccessEndpoint
        ):
            raise ValueError("Invalid access endpoint")

        _enum(self.action, AccessAction, "action")

        if (
            type(self.schema_version) is not int
            or self.schema_version != ACCESS_POLICY_SCHEMA_VERSION
        ):
            raise ValueError("Invalid access schema version")

        object.__setattr__(
            self,
            "requested_at",
            _timestamp(self.requested_at, "requested_at"),
        )

        _deny_authority(self.execution_authorized)

    @property
    def principal_authenticated(self):
        return False

    @property
    def communication_authorized(self):
        return False


@dataclass(frozen=True, slots=True)
class AccessPolicyObservation:
    policy_id: str
    policy_revision: int
    source: AccessEndpoint
    destination: AccessEndpoint
    principal_id: str
    action: AccessAction
    evidence_reference: str
    observed_at: datetime
    valid_until: datetime
    verification_state: MembershipVerificationState
    reference_decision: ReferenceDecision = ReferenceDecision.DENY
    execution_authorized: bool = False

    def __post_init__(self):
        for field in (
            "policy_id", "principal_id", "evidence_reference",
        ):
            _reference(getattr(self, field), field)

        _revision(self.policy_revision, "policy_revision")

        if (
            type(self.source) is not AccessEndpoint
            or type(self.destination) is not AccessEndpoint
        ):
            raise ValueError("Invalid policy endpoint")

        _enum(self.action, AccessAction, "action")

        _enum(
            self.verification_state,
            MembershipVerificationState,
            "verification_state",
        )

        if self.reference_decision is not ReferenceDecision.DENY:
            raise ValueError("Only default-deny reference is supported")

        observed = _timestamp(self.observed_at, "observed_at")
        expires = _timestamp(self.valid_until, "valid_until")

        if not timedelta(0) < expires-observed <= MAX_REFERENCE_VALIDITY:
            raise ValueError("Invalid policy validity window")

        object.__setattr__(self, "observed_at", observed)
        object.__setattr__(self, "valid_until", expires)

        _deny_authority(self.execution_authorized)

    @property
    def communication_authorized(self):
        return False

    @property
    def policy_authenticated(self):
        return False


@dataclass(frozen=True, slots=True)
class AccessPolicyReference:
    policy_id: str
    expected_policy_revision: int
    expected_request_id: str
    expected_principal_id: str
    expected_source: AccessEndpoint
    expected_destination: AccessEndpoint
    expected_action: AccessAction
    expected_policy_evidence_reference: str
    expected_request_evidence_reference: str
    reference_decision: ReferenceDecision = ReferenceDecision.DENY
    execution_authorized: bool = False

    def __post_init__(self):
        for field in (
            "policy_id",
            "expected_request_id",
            "expected_principal_id",
            "expected_policy_evidence_reference",
            "expected_request_evidence_reference",
        ):
            _reference(getattr(self, field), field)

        _revision(
            self.expected_policy_revision,
            "expected_policy_revision",
        )

        if (
            type(self.expected_source) is not AccessEndpoint
            or type(self.expected_destination) is not AccessEndpoint
        ):
            raise ValueError("Invalid expected endpoint")

        _enum(
            self.expected_action,
            AccessAction,
            "expected_action",
        )

        if self.reference_decision is not ReferenceDecision.DENY:
            raise ValueError("Reference permission is prohibited")

        _deny_authority(self.execution_authorized)


@dataclass(frozen=True, slots=True)
class AccessPolicyAssessment:
    state: AccessPolicyState
    reason_codes: tuple[str, ...]
    request_id: str
    policy_id: str | None
    policy_revision: int | None

    @property
    def reference_decision(self):
        return ReferenceDecision.DENY

    @property
    def reference_consistent(self):
        return self.state is AccessPolicyState.CURRENT_REFERENCE

    @property
    def execution_authorized(self):
        return False

    @property
    def communication_authorized(self):
        return False

    @property
    def access_authorized(self):
        return False

    @property
    def principal_authenticated(self):
        return False

    @property
    def policy_authenticated(self):
        return False

    @property
    def live_policy_verified(self):
        return False

    @property
    def live_resource_ownership_verified(self):
        return False

    @property
    def firewall_modification_authorized(self):
        return False

    @property
    def automatic_recovery_authorized(self):
        return False

    @property
    def automatic_failover_authorized(self):
        return False


def assess_access_policy(
    request: AccessRequest,
    *,
    observation: AccessPolicyObservation | None,
    reference: AccessPolicyReference,
    evaluated_at: datetime,
    maximum_age: timedelta,
) -> AccessPolicyAssessment:
    """Compare supplied evidence against independent references.

    Precedence: rejected, conflicting, stale, insufficient, current.
    Every result retains the existing default-deny decision.
    """
    if type(request) is not AccessRequest:
        raise TypeError("Invalid access request")

    if type(reference) is not AccessPolicyReference:
        raise TypeError("Invalid access policy reference")

    if (
        observation is not None
        and type(observation) is not AccessPolicyObservation
    ):
        raise TypeError("Invalid access policy observation")

    evaluated = _timestamp(evaluated_at, "evaluated_at")

    if (
        type(maximum_age) is not timedelta
        or not timedelta(0) < maximum_age <= MAX_REFERENCE_VALIDITY
    ):
        raise ValueError("Invalid maximum_age")

    rejected = []
    conflicting = []
    stale = []
    insufficient = []

    request_checks = (
        (
            request.request_id == reference.expected_request_id,
            "REQUEST_ID_MISMATCH",
        ),
        (
            request.principal_id == reference.expected_principal_id,
            "REQUEST_PRINCIPAL_MISMATCH",
        ),
        (
            request.source == reference.expected_source,
            "REQUEST_SOURCE_MISMATCH",
        ),
        (
            request.destination == reference.expected_destination,
            "REQUEST_DESTINATION_MISMATCH",
        ),
        (
            request.action is reference.expected_action,
            "REQUEST_ACTION_MISMATCH",
        ),
        (
            request.evidence_reference ==
            reference.expected_request_evidence_reference,
            "REQUEST_EVIDENCE_MISMATCH",
        ),
    )

    for valid, reason in request_checks:
        if not valid:
            conflicting.append(reason)

    if request.requested_at > evaluated:
        rejected.append("REQUEST_FROM_FUTURE")
    elif evaluated-request.requested_at > maximum_age:
        stale.append("REQUEST_EXPIRED")

    decision = reference_decision(
        request.source.zone_id,
        request.destination.zone_id,
    )

    if decision is not ReferenceDecision.DENY:
        rejected.append("DEFAULT_DENY_REFERENCE_CHANGED")

    if observation is None:
        insufficient.append("POLICY_OBSERVATION_MISSING")

    else:
        state = observation.verification_state.value

        if state == "REJECTED":
            rejected.append("POLICY_EVIDENCE_REJECTED")
        elif state == "CONFLICTING":
            conflicting.append("POLICY_EVIDENCE_CONFLICTING")
        elif state == "STALE":
            stale.append("POLICY_EVIDENCE_STALE")
        elif state != "VERIFIED":
            insufficient.append("POLICY_EVIDENCE_UNVERIFIED")

        policy_checks = (
            (
                observation.policy_id == reference.policy_id,
                "POLICY_ID_MISMATCH",
            ),
            (
                observation.principal_id ==
                reference.expected_principal_id,
                "POLICY_PRINCIPAL_MISMATCH",
            ),
            (
                observation.source == reference.expected_source,
                "POLICY_SOURCE_MISMATCH",
            ),
            (
                observation.destination ==
                reference.expected_destination,
                "POLICY_DESTINATION_MISMATCH",
            ),
            (
                observation.action is reference.expected_action,
                "POLICY_ACTION_MISMATCH",
            ),
            (
                observation.evidence_reference ==
                reference.expected_policy_evidence_reference,
                "POLICY_EVIDENCE_MISMATCH",
            ),
        )

        for valid, reason in policy_checks:
            if not valid:
                conflicting.append(reason)

        if observation.policy_revision > reference.expected_policy_revision:
            conflicting.append("POLICY_REVISION_AHEAD")
        elif observation.policy_revision < reference.expected_policy_revision:
            stale.append("POLICY_REVISION_BEHIND")

        if observation.observed_at > evaluated:
            rejected.append("POLICY_OBSERVATION_FROM_FUTURE")
        elif evaluated-observation.observed_at > maximum_age:
            stale.append("POLICY_OBSERVATION_EXPIRED")

        if evaluated >= observation.valid_until:
            stale.append("POLICY_VALIDITY_EXPIRED")

        if observation.observed_at > request.requested_at:
            insufficient.append("POLICY_POSTDATES_REQUEST")

    if rejected:
        state = AccessPolicyState.REJECTED
    elif conflicting:
        state = AccessPolicyState.CONFLICTING
    elif stale:
        state = AccessPolicyState.STALE
    elif insufficient:
        state = AccessPolicyState.INSUFFICIENT_EVIDENCE
    else:
        state = AccessPolicyState.CURRENT_REFERENCE

    reasons = tuple(dict.fromkeys(
        rejected + conflicting + stale + insufficient
    ))

    return AccessPolicyAssessment(
        state=state,
        reason_codes=reasons or ("CURRENT_DENY_REFERENCE",),
        request_id=request.request_id,
        policy_id=(
            observation.policy_id
            if observation is not None else None
        ),
        policy_revision=(
            observation.policy_revision
            if observation is not None else None
        ),
    )
