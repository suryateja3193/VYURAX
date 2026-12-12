"""Read-only administrative session lifecycle and expiry assessment."""
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from backend.app.models.layer7_infrastructure_models import (
    ReferenceBoundary, SessionReference, SessionState, AdministrativeRequest,
    detached, exact, identifier, revision, utc,
)
from backend.app.core.layer7_account_references import Availability, fresh
from backend.app.core.layer7_privileged_policy import assess_privileged_policy


class SessionOutcome(str, Enum):
    REVIEWABLE_REFERENCE = 'REVIEWABLE_REFERENCE'
    DENIED_REFERENCE = 'DENIED_REFERENCE'
    UNKNOWN = 'UNKNOWN'
    UNAVAILABLE = 'UNAVAILABLE'
    REJECTED = 'REJECTED'


@dataclass(frozen=True, slots=True)
class SessionAssessment(ReferenceBoundary):
    outcome: SessionOutcome
    evaluated_at: datetime

    def __post_init__(self):
        exact(self.outcome, SessionOutcome)
        utc(self.evaluated_at)


def assess_administrative_session(session, request, expected_session_id, expected_session_revision,
                                  evaluated_at, *, policy, expected_policy_id, expected_policy_revision,
                                  contexts, assets, expected_asset_revision, accounts,
                                  expected_account_inventory_revision, identity,
                                  availability=Availability.AVAILABLE):
    utc(evaluated_at)
    O = SessionOutcome
    def result(outcome):
        return SessionAssessment(outcome, evaluated_at)
    try:
        request = detached(request, AdministrativeRequest)
        identifier(expected_session_id)
        revision(expected_session_revision)
        exact(availability, Availability)
        if availability is Availability.UNAVAILABLE:
            return result(O.UNAVAILABLE)
        if availability is Availability.UNKNOWN or session is None:
            return result(O.UNKNOWN)
        session = detached(session, SessionReference)
        if (session.request != request or session.session_id != expected_session_id
                or session.revision != expected_session_revision or session.observed_at > evaluated_at):
            return result(O.REJECTED)
        if not fresh(session.observed_at, evaluated_at):
            return result(O.UNKNOWN)
        if session.expires_at <= evaluated_at or session.state in (SessionState.CLOSED_REPORTED, SessionState.REVOKED_REPORTED):
            return result(O.DENIED_REFERENCE)
        if session.state is SessionState.UNKNOWN:
            return result(O.UNKNOWN)
        assessment = assess_privileged_policy(request, policy, expected_policy_id, expected_policy_revision,
                                               contexts, assets, expected_asset_revision, accounts,
                                               expected_account_inventory_revision, identity, evaluated_at)
        return result(O(assessment.outcome.value))
    except (ValueError, TypeError, AttributeError):
        return result(O.REJECTED)


def validate_session_transition(previous, proposed, evaluated_at):
    """Validate a complete reported successor; never create or revoke sessions."""
    previous = detached(previous, SessionReference)
    proposed = detached(proposed, SessionReference)
    utc(evaluated_at)
    if (previous.request != proposed.request or previous.session_id != proposed.session_id
            or proposed.revision != previous.revision + 1 or previous.opened_at != proposed.opened_at
            or previous.expires_at != proposed.expires_at or proposed.observed_at <= previous.observed_at
            or not fresh(proposed.observed_at, evaluated_at)):
        raise ValueError('Invalid session transition')
    allowed = {
        SessionState.OPEN_REPORTED: (SessionState.OPEN_REPORTED, SessionState.CLOSED_REPORTED, SessionState.REVOKED_REPORTED, SessionState.UNKNOWN),
        SessionState.UNKNOWN: (SessionState.UNKNOWN, SessionState.CLOSED_REPORTED, SessionState.REVOKED_REPORTED),
        SessionState.CLOSED_REPORTED: (SessionState.CLOSED_REPORTED,),
        SessionState.REVOKED_REPORTED: (SessionState.REVOKED_REPORTED,),
    }
    if proposed.state not in allowed[previous.state] or (proposed.state is SessionState.OPEN_REPORTED and proposed.expires_at <= evaluated_at):
        raise ValueError('Ineligible session state transition')
    return proposed
