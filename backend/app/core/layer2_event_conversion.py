"""Non-executing conversion of reassessed threat review evidence.

The generated records are offline descriptions, not authenticated
events, confirmed incidents, delivered alerts or response authority.
"""

import hashlib
import json

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from backend.app.core.layer2_zones import ReferenceDecision

from backend.app.core.layer2_threat_response import (
    ThreatReviewEvidence,
    ThreatReviewReference,
    ThreatReviewAssessment,
    assess_threat_review,
)

from backend.app.core.layer2_security_event import (
    SecurityEventRecord,
    SecurityAlertRecord,
    EventEvidenceState,
    event_kind,
    alert_purpose,
)


CONVERSION_SCHEMA_VERSION = 1


def _stable_identity(namespace, review_id):
    """Derive a stable logical identity, not a signature."""

    encoded = json.dumps(
        ["VYURAX-L2", CONVERSION_SCHEMA_VERSION,
         namespace, review_id],
        ensure_ascii=True,
        separators=(",", ":"),
    ).encode("ascii")

    return (
        namespace+"-"+
        hashlib.sha256(encoded).hexdigest()
    )


@dataclass(frozen=True, slots=True)
class PreparedSecurityEvent:
    event: SecurityEventRecord
    alert: SecurityAlertRecord
    assessment: ThreatReviewAssessment

    @property
    def reference_decision(self):
        return ReferenceDecision.DENY

    @property
    def human_review_required(self):
        return True

    @property
    def execution_authorized(self):
        return False

    @property
    def source_authenticated(self):
        return False

    @property
    def principal_authenticated(self):
        return False

    @property
    def threat_confirmed(self):
        return False

    @property
    def lateral_movement_confirmed(self):
        return False

    @property
    def automatic_response_authorized(self):
        return False

    @property
    def communication_authorized(self):
        return False

    @property
    def firewall_modification_authorized(self):
        return False

    @property
    def quarantine_authorized(self):
        return False

    @property
    def automatic_recovery_authorized(self):
        return False

    @property
    def automatic_failover_authorized(self):
        return False

    @property
    def trusted_event_issuance_verified(self):
        return False

    @property
    def durable_persistence_verified(self):
        return False

    @property
    def delivery_verified(self):
        return False

    @property
    def replay_protection_verified(self):
        return False


def prepare_security_event(
    evidence: ThreatReviewEvidence,
    *,
    reference: ThreatReviewReference,
    evaluated_at: datetime,
    maximum_age: timedelta,
) -> PreparedSecurityEvent:
    """Reassess raw review contracts and prepare descriptive records.

    Event observation time means the review assessment time,
    not the original network activity timestamp.

    The same review identity produces stable event/alert identities.
    Revisions preserve the supplied review revision. Conflicting
    payloads under one identity/revision must be reconciled by a
    later durable persistence layer.

    No caller-supplied assessment is accepted as trusted.
    """

    assessment = assess_threat_review(
        evidence,
        reference=reference,
        evaluated_at=evaluated_at,
        maximum_age=maximum_age,
    )

    state = EventEvidenceState(
        assessment.state.value
    )

    # Use the recomputed review assessment timestamp rather
    # than claiming that the underlying network activity
    # occurred when the security event was prepared.

    assessed_at = assessment.assessed_at.astimezone(
        timezone.utc
    )

    current = (
        state is EventEvidenceState.CURRENT_REFERENCE
    )

    event = SecurityEventRecord(
        event_id=_stable_identity(
            "l2-event", evidence.review_id,
        ),
        event_revision=evidence.review_revision,
        review_id=evidence.review_id,
        review_revision=evidence.review_revision,
        correlation_id=evidence.correlation.correlation_id,
        kind=event_kind(state),
        evidence_state=state,
        observed_at=assessed_at,
        recorded_at=assessed_at,
        valid_until=assessment.valid_until if current else None,
        reason_codes=assessment.reason_codes,
        evidence_event_ids=(
            assessment.reviewable_event_ids
            if current else ()
        ),
        resource_ids=(
            assessment.reviewable_resource_ids
            if current else ()
        ),
    )

    alert = SecurityAlertRecord(
        alert_id=_stable_identity(
            "l2-alert", evidence.review_id,
        ),
        alert_revision=event.event_revision,
        event_id=event.event_id,
        event_revision=event.event_revision,
        purpose=alert_purpose(state),
        created_at=assessed_at,
    )

    return PreparedSecurityEvent(
        event=event,
        alert=alert,
        assessment=assessment,
    )
