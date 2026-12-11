"""Reference-only session and credential lifecycle security.

No secret material, live sessions, credential issuance, credential
rotation, revocation, or external enforcement is implemented here.
"""

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
import re

from backend.app.core.layer3_rbac_abac import IdentityKey

from backend.app.core.layer3_least_privilege import (
    LeastPrivilegeRequest,
    LeastPrivilegeOutcome,
    evaluate_least_privilege,
)


MAX_REVISION = 2**63 - 1
MAX_OBSERVATION_AGE_SECONDS = 300


class ReferenceState(str, Enum):
    ISSUED = "ISSUED"
    VALID = "VALID"
    EXPIRED = "EXPIRED"
    REVOKED = "REVOKED"
    UNKNOWN = "UNKNOWN"


class SessionCredentialOutcome(str, Enum):
    DENIED = "DENIED"
    REFERENCE_PERMIT = "REFERENCE_PERMIT"


class SessionCredentialReason(str, Enum):
    UPSTREAM_DENIED = "UPSTREAM_DENIED"
    UPSTREAM_RESTRICTION_MISMATCH = "UPSTREAM_RESTRICTION_MISMATCH"
    SESSION_MISSING = "SESSION_MISSING"
    CREDENTIAL_MISSING = "CREDENTIAL_MISSING"
    SESSION_BINDING_MISMATCH = "SESSION_BINDING_MISMATCH"
    CREDENTIAL_BINDING_MISMATCH = "CREDENTIAL_BINDING_MISMATCH"
    SUBJECT_MISMATCH = "SUBJECT_MISMATCH"
    INVENTORY_REVISION_MISMATCH = "INVENTORY_REVISION_MISMATCH"
    SESSION_CREDENTIAL_MISMATCH = "SESSION_CREDENTIAL_MISMATCH"
    SESSION_ISSUED = "SESSION_ISSUED"
    SESSION_UNKNOWN = "SESSION_UNKNOWN"
    SESSION_REVOKED = "SESSION_REVOKED"
    SESSION_EXPIRED = "SESSION_EXPIRED"
    CREDENTIAL_ISSUED = "CREDENTIAL_ISSUED"
    CREDENTIAL_UNKNOWN = "CREDENTIAL_UNKNOWN"
    CREDENTIAL_REVOKED = "CREDENTIAL_REVOKED"
    CREDENTIAL_EXPIRED = "CREDENTIAL_EXPIRED"
    FUTURE_EVIDENCE = "FUTURE_EVIDENCE"
    STALE_EVIDENCE = "STALE_EVIDENCE"
    LIFETIME_CONFLICT = "LIFETIME_CONFLICT"
    REFERENCE_ONLY = "REFERENCE_ONLY"


def _reference(value):
    if (
        type(value) is not str
        or re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}",
            value,
        ) is None
    ):
        raise ValueError("Invalid bounded reference identifier")


def _revision(value):
    if type(value) is not int or not 1 <= value <= MAX_REVISION:
        raise ValueError("Invalid revision")


def _time(value):
    if (
        type(value) is not datetime
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError("Timezone-aware datetime required")


def _validate_observation(item):
    _reference(item.reference)
    _revision(item.revision)
    _revision(item.inventory_revision)

    if type(item.subject) is not IdentityKey:
        raise ValueError("Invalid subject reference")

    if type(item.state) is not ReferenceState:
        raise ValueError("Invalid reference state")

    for value in (
        item.issued_at,
        item.observed_at,
        item.expires_at,
    ):
        _time(value)

    if item.expires_at <= item.issued_at:
        raise ValueError("Invalid reference lifetime")

    if item.observed_at < item.issued_at:
        raise ValueError("Observation precedes issuance")


@dataclass(frozen=True, slots=True)
class CredentialReference:
    reference: str
    subject: IdentityKey
    revision: int
    inventory_revision: int
    state: ReferenceState
    issued_at: datetime
    observed_at: datetime
    expires_at: datetime

    def __post_init__(self):
        _validate_observation(self)


@dataclass(frozen=True, slots=True)
class SessionReference:
    reference: str
    subject: IdentityKey
    revision: int
    inventory_revision: int
    state: ReferenceState
    issued_at: datetime
    observed_at: datetime
    expires_at: datetime
    credential_reference: str
    credential_revision: int

    def __post_init__(self):
        _validate_observation(self)
        _reference(self.credential_reference)
        _revision(self.credential_revision)


@dataclass(frozen=True, slots=True)
class SessionCredentialRequest:
    upstream: LeastPrivilegeRequest
    session_reference: str
    expected_session_revision: int
    credential_reference: str
    expected_credential_revision: int

    def __post_init__(self):
        if type(self.upstream) is not LeastPrivilegeRequest:
            raise ValueError("Invalid upstream request")

        _reference(self.session_reference)
        _reference(self.credential_reference)
        _revision(self.expected_session_revision)
        _revision(self.expected_credential_revision)


@dataclass(frozen=True, slots=True)
class SessionCredentialEvaluation:
    request_id: str
    outcome: SessionCredentialOutcome
    reason: SessionCredentialReason

    access_granted: bool = field(default=False, init=False)
    operationally_authorized: bool = field(default=False, init=False)
    operational_execution_authorized: bool = field(default=False, init=False)
    session_provenance_authenticated: bool = field(default=False, init=False)
    credential_provenance_authenticated: bool = field(default=False, init=False)
    credential_material_verified: bool = field(default=False, init=False)
    approval_provenance_authenticated: bool = field(default=False, init=False)
    live_session_verified: bool = field(default=False, init=False)
    session_termination_authorized: bool = field(default=False, init=False)
    credential_revocation_authorized: bool = field(default=False, init=False)
    credential_rotation_authorized: bool = field(default=False, init=False)
    human_review_required: bool = field(default=True, init=False)


_ALLOWED_TRANSITIONS = {
    ReferenceState.ISSUED: frozenset({
        ReferenceState.VALID,
        ReferenceState.UNKNOWN,
        ReferenceState.REVOKED,
        ReferenceState.EXPIRED,
    }),
    ReferenceState.VALID: frozenset({
        ReferenceState.VALID,
        ReferenceState.UNKNOWN,
        ReferenceState.REVOKED,
        ReferenceState.EXPIRED,
    }),
    ReferenceState.UNKNOWN: frozenset({
        ReferenceState.UNKNOWN,
        ReferenceState.REVOKED,
        ReferenceState.EXPIRED,
    }),
    ReferenceState.REVOKED: frozenset(),
    ReferenceState.EXPIRED: frozenset(),
}


def validate_reference_transition(previous, current):
    """Validate two offline observations without mutating any state."""

    if type(previous) not in (CredentialReference, SessionReference):
        raise ValueError("Invalid previous reference")

    if type(current) is not type(previous):
        raise ValueError("Reference type changed")

    for name in (
        "reference", "subject", "issued_at", "expires_at",
    ):
        if getattr(previous, name) != getattr(current, name):
            raise ValueError("Immutable reference binding changed")

    if type(previous) is SessionReference:
        if (
            previous.credential_reference != current.credential_reference
            or previous.credential_revision != current.credential_revision
        ):
            raise ValueError("Session credential binding changed")

    if current.revision != previous.revision + 1:
        raise ValueError("Non-sequential reference revision")

    if current.inventory_revision < previous.inventory_revision:
        raise ValueError("Inventory revision rollback")

    if current.observed_at <= previous.observed_at:
        raise ValueError("Non-monotonic reference observation")

    if current.state not in _ALLOWED_TRANSITIONS[previous.state]:
        raise ValueError("Disallowed lifecycle reference transition")

    if (
        current.state is ReferenceState.VALID
        and current.observed_at >= current.expires_at
    ):
        raise ValueError("Expired reference cannot become valid")

    if (
        current.state is ReferenceState.EXPIRED
        and current.observed_at < current.expires_at
    ):
        raise ValueError("Premature expiration observation")

    return None


def evaluate_session_credentials(
    request,
    inventory,
    least_policy,
    combined_policy,
    base_policy,
    session=None,
    credential=None,
):
    """Evaluate reference consistency; never grant live access."""

    if type(request) is not SessionCredentialRequest:
        raise ValueError("Invalid session credential request")

    if session is not None and type(session) is not SessionReference:
        raise ValueError("Invalid session observation")

    if credential is not None and type(credential) is not CredentialReference:
        raise ValueError("Invalid credential observation")

    access = request.upstream.combined.authorization

    R = SessionCredentialReason
    O = SessionCredentialOutcome

    def deny(reason):
        return SessionCredentialEvaluation(
            access.request_id,
            O.DENIED,
            reason,
        )

    upstream = evaluate_least_privilege(
        request.upstream,
        inventory,
        least_policy,
        combined_policy,
        base_policy,
    )

    if upstream.outcome is not LeastPrivilegeOutcome.REFERENCE_PERMIT:
        return deny(R.UPSTREAM_DENIED)

    for flag in (
        "access_granted",
        "operationally_authorized",
        "operational_execution_authorized",
        "approval_provenance_authenticated",
        "role_provenance_authenticated",
        "attribute_provenance_authenticated",
    ):
        if getattr(upstream, flag) is not False:
            return deny(R.UPSTREAM_RESTRICTION_MISMATCH)

    if upstream.human_review_required is not True:
        return deny(R.UPSTREAM_RESTRICTION_MISMATCH)

    if session is None:
        return deny(R.SESSION_MISSING)

    if credential is None:
        return deny(R.CREDENTIAL_MISSING)

    if (
        session.reference != request.session_reference
        or session.revision != request.expected_session_revision
    ):
        return deny(R.SESSION_BINDING_MISMATCH)

    if (
        credential.reference != request.credential_reference
        or credential.revision != request.expected_credential_revision
    ):
        return deny(R.CREDENTIAL_BINDING_MISMATCH)

    if (
        session.subject != access.subject
        or credential.subject != access.subject
    ):
        return deny(R.SUBJECT_MISMATCH)

    if (
        session.inventory_revision != inventory.revision
        or credential.inventory_revision != inventory.revision
    ):
        return deny(R.INVENTORY_REVISION_MISMATCH)

    if (
        session.credential_reference != credential.reference
        or session.credential_revision != credential.revision
    ):
        return deny(R.SESSION_CREDENTIAL_MISMATCH)

    for item, prefix in (
        (credential, "CREDENTIAL"),
        (session, "SESSION"),
    ):
        if item.state is not ReferenceState.VALID:
            return deny(R[f"{prefix}_{item.state.name}"])

    now = access.evaluated_at
    _time(now)

    for item, prefix in (
        (credential, "CREDENTIAL"),
        (session, "SESSION"),
    ):
        if item.observed_at > now or item.issued_at > now:
            return deny(R.FUTURE_EVIDENCE)

        if now >= item.expires_at:
            return deny(R[f"{prefix}_EXPIRED"])

        if now - item.observed_at >= timedelta(
            seconds=MAX_OBSERVATION_AGE_SECONDS
        ):
            return deny(R.STALE_EVIDENCE)

    if (
        session.issued_at < credential.issued_at
        or session.expires_at > credential.expires_at
    ):
        return deny(R.LIFETIME_CONFLICT)

    return SessionCredentialEvaluation(
        access.request_id,
        O.REFERENCE_PERMIT,
        R.REFERENCE_ONLY,
    )
