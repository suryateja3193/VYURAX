"""Reference-only identity remediation assessment.

No identity administration, remediation execution, trust restoration,
journal mutation, or ownership acquisition is performed.

The supplied database and identity telemetry are unauthenticated
references. Reviewable results confer no execution authority.
"""

from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from hashlib import sha256
import json
import re
import sqlite3

from backend.app.core.event_store import EventStore

from backend.app.core.operation_ownership import (
    require_operation_claims,
)

from backend.app.core.trust_generation import (
    TrustGenerationContext,
    validate_remediation_generation,
    require_operational_generation_capacity,
)

from backend.app.models.acrr_models import (
    RemediationRecord,
    RemediationState,
    is_terminal_remediation_state,
)

from backend.app.core.layer3_rbac_abac import IdentityKey

from backend.app.core.layer3_identity_telemetry import (
    IdentityTelemetryBatch,
    event_fingerprint,
)

from backend.app.core.layer3_identity_threats import (
    ClassificationStatus,
    classify_identity_threats,
)


MAX_REFERENCE_AGE = timedelta(seconds=300)


class IdentityRemediationAction(str, Enum):
    REVIEW_ONLY = "REVIEW_ONLY"
    ACCOUNT_SUSPENSION_REFERENCE = "ACCOUNT_SUSPENSION_REFERENCE"
    CREDENTIAL_REVOCATION_REFERENCE = "CREDENTIAL_REVOCATION_REFERENCE"
    TRUST_RESTORATION_REFERENCE = "TRUST_RESTORATION_REFERENCE"


class IdentityRemediationOutcome(str, Enum):
    REVIEWABLE_REFERENCE = "REVIEWABLE_REFERENCE"
    REJECTED = "REJECTED"
    UNKNOWN = "UNKNOWN"
    HISTORICAL_COMPLETION = "HISTORICAL_COMPLETION"
    HISTORICAL_FAILURE = "HISTORICAL_FAILURE"
    RECONCILIATION_REQUIRED = "RECONCILIATION_REQUIRED"
    NON_PREPARED_REFERENCE = "NON_PREPARED_REFERENCE"


class IdentityRemediationReason(str, Enum):
    REFERENCE_ONLY = "REFERENCE_ONLY"
    READ_ONLY_CONTEXT_REQUIRED = "READ_ONLY_CONTEXT_REQUIRED"
    SCOPE_MISMATCH = "SCOPE_MISMATCH"
    GENERATION_BINDING_MISMATCH = "GENERATION_BINDING_MISMATCH"
    REMEDIATION_MISSING = "REMEDIATION_MISSING"
    JOURNAL_INVALID = "JOURNAL_INVALID"
    OWNERSHIP_UNVERIFIED = "OWNERSHIP_UNVERIFIED"
    BASELINE_INVALID = "BASELINE_INVALID"
    EVIDENCE_UNAVAILABLE = "EVIDENCE_UNAVAILABLE"
    EVIDENCE_REJECTED = "EVIDENCE_REJECTED"
    EVIDENCE_BINDING_MISMATCH = "EVIDENCE_BINDING_MISMATCH"
    NO_RECOGNIZED_INDICATOR = "NO_RECOGNIZED_INDICATOR"
    STALE_REFERENCE = "STALE_REFERENCE"
    FUTURE_REFERENCE = "FUTURE_REFERENCE"
    HISTORICAL_OUTCOME = "HISTORICAL_OUTCOME"
    RECONCILIATION_REQUIRED = "RECONCILIATION_REQUIRED"
    NON_PREPARED_STATE = "NON_PREPARED_STATE"
    TRUST_RESTORATION_PROHIBITED = "TRUST_RESTORATION_PROHIBITED"
    STORAGE_UNAVAILABLE = "STORAGE_UNAVAILABLE"
    UPSTREAM_RESTRICTION_MISMATCH = "UPSTREAM_RESTRICTION_MISMATCH"


def _identifier(value):
    if (
        type(value) is not str
        or re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}",
            value,
        ) is None
    ):
        raise ValueError("Invalid bounded identifier")


def _digest(value):
    if (
        type(value) is not str
        or re.fullmatch(r"[0-9a-f]{64}", value) is None
    ):
        raise ValueError("Invalid SHA-256 reference")


def _time(value):
    if (
        type(value) is not datetime
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError("Timezone-aware datetime required")

    return value.astimezone(timezone.utc)


@dataclass(frozen=True, slots=True)
class Layer3RemediationRequest:
    remediation_id: str
    context: TrustGenerationContext
    subject: IdentityKey
    action: IdentityRemediationAction
    event_id: str
    origin_reference: str
    evidence_sha256: str
    observed_at: datetime

    def __post_init__(self):
        for value in (
            self.remediation_id,
            self.event_id,
            self.origin_reference,
        ):
            _identifier(value)

        _digest(self.evidence_sha256)
        _time(self.observed_at)

        if type(self.context) is not TrustGenerationContext:
            raise ValueError("Invalid trust generation context")

        if type(self.subject) is not IdentityKey:
            raise ValueError("Invalid identity subject")

        if type(self.action) is not IdentityRemediationAction:
            raise ValueError("Invalid remediation action reference")


@dataclass(frozen=True, slots=True)
class Layer3RemediationAssessment:
    remediation_id: str
    outcome: IdentityRemediationOutcome
    reason: IdentityRemediationReason
    evaluated_at: datetime

    recorded_state: RemediationState | None = None
    requested_action: IdentityRemediationAction | None = None
    reference_fingerprint: str | None = None
    evidence_sha256: str | None = None
    history_entries: int = 0

    ownership_reference_verified: bool = False
    generation_reference_verified: bool = False
    evidence_reference_verified: bool = False

    access_granted: bool = field(default=False, init=False)
    account_suspended: bool = field(default=False, init=False)
    credential_revoked: bool = field(default=False, init=False)
    sessions_terminated: bool = field(default=False, init=False)
    privileges_restored: bool = field(default=False, init=False)
    trust_restored: bool = field(default=False, init=False)
    remediation_executed: bool = field(default=False, init=False)
    journal_mutated: bool = field(default=False, init=False)
    ownership_acquired: bool = field(default=False, init=False)
    durable_idempotency_enforced: bool = field(
        default=False, init=False
    )
    identity_evidence_provenance_authenticated: bool = field(
        default=False, init=False
    )
    identity_operation_binding_authenticated: bool = field(
        default=False, init=False
    )
    snapshot_provenance_authenticated: bool = field(
        default=False, init=False
    )
    external_remediation_verified: bool = field(
        default=False, init=False
    )
    operationally_authorized: bool = field(default=False, init=False)
    operational_execution_authorized: bool = field(
        default=False, init=False
    )
    human_review_required: bool = field(default=True, init=False)
    fresh_authentication_required: bool = field(default=True, init=False)
    fresh_authorization_required: bool = field(default=True, init=False)


def _reference_fingerprint(request, record):
    payload = {
        "schema": "VYURAX:L3:ACRR:REFERENCE:V1",
        "remediation_id": request.remediation_id,
        "recovery_id": record.recovery_id,
        "context": asdict(request.context),
        "subject": asdict(request.subject),
        "requested_action": request.action.value,
        "event_id": request.event_id,
        "origin_reference": request.origin_reference,
        "evidence_sha256": request.evidence_sha256,
        "record_state": record.state.value,
        "record_updated_at": record.updated_at.isoformat(),
    }

    return sha256(
        json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    ).hexdigest()


def assess_layer3_remediation_reference(
    request,
    connection,
    telemetry,
    inventory,
    evaluated_at,
):
    """Inspect references without changing identity or remediation state."""

    if type(request) is not Layer3RemediationRequest:
        raise ValueError("Invalid Layer 3 remediation request")

    now = _time(evaluated_at)
    observed = _time(request.observed_at)

    O = IdentityRemediationOutcome
    R = IdentityRemediationReason
    S = RemediationState

    def result(outcome, reason, **details):
        return Layer3RemediationAssessment(
            remediation_id=request.remediation_id,
            outcome=outcome,
            reason=reason,
            evaluated_at=now,
            **details,
        )

    def rejected(reason):
        return result(O.REJECTED, reason)

    def unknown(reason):
        return result(O.UNKNOWN, reason)

    context = request.context

    if context.layer_id != 3:
        return rejected(R.SCOPE_MISMATCH)

    prefix = f"L3-{context.formation.upper()}"

    if {
        context.component_id,
        context.active_component_id,
    } != {
        prefix+"-ACTIVE",
        prefix+"-STANDBY",
    }:
        return rejected(R.SCOPE_MISMATCH)

    if observed > now:
        return rejected(R.FUTURE_REFERENCE)

    if now-observed >= MAX_REFERENCE_AGE:
        return rejected(R.STALE_REFERENCE)

    if request.action is (
        IdentityRemediationAction.TRUST_RESTORATION_REFERENCE
    ):
        return rejected(R.TRUST_RESTORATION_PROHIBITED)

    if type(connection) is not sqlite3.Connection:
        return unknown(R.READ_ONLY_CONTEXT_REQUIRED)

    try:
        if (
            not connection.in_transaction
            or connection.row_factory is not sqlite3.Row
            or connection.execute(
                "PRAGMA query_only"
            ).fetchone()[0] != 1
            or connection.execute(
                "PRAGMA foreign_keys"
            ).fetchone()[0] != 1
        ):
            return unknown(R.READ_ONLY_CONTEXT_REQUIRED)

        try:
            remediation, history = (
                EventStore._read_validated_remediation(
                    connection,
                    request.remediation_id,
                )
            )

        except (ValueError, RuntimeError, TypeError):
            return rejected(R.JOURNAL_INVALID)

        if remediation is None:
            return unknown(R.REMEDIATION_MISSING)

        if (
            type(remediation) is not RemediationRecord
            or type(history) is not tuple
            or not history
            or remediation.remediation_id != request.remediation_id
        ):
            return rejected(R.JOURNAL_INVALID)

        if (
            remediation.layer_id != 3
            or remediation.formation != context.formation
        ):
            return rejected(R.SCOPE_MISMATCH)

        try:
            if validate_remediation_generation(
                remediation, context
            ) is not True:
                return rejected(R.GENERATION_BINDING_MISMATCH)

        except (ValueError, PermissionError, RuntimeError):
            return rejected(R.GENERATION_BINDING_MISMATCH)

        updated = _time(remediation.updated_at)

        if updated > observed:
            return rejected(R.FUTURE_REFERENCE)

        if is_terminal_remediation_state(remediation.state):
            remaining_claim = connection.execute(
                """
                SELECT component_id
                FROM component_operation_claims
                WHERE remediation_id=?
                """,
                (request.remediation_id,),
            ).fetchone()

            if remaining_claim is not None:
                return rejected(R.OWNERSHIP_UNVERIFIED)

            historical = (
                O.HISTORICAL_COMPLETION
                if remediation.state is S.COMPLETED
                else O.HISTORICAL_FAILURE
            )

            return result(
                historical,
                R.HISTORICAL_OUTCOME,
                recorded_state=remediation.state,
                history_entries=len(history),
            )

        try:
            claims = require_operation_claims(
                connection,
                "ACRR",
                request.remediation_id,
            )

            if (
                len(claims) != 1
                or set(claims) != {context.component_id}
            ):
                return rejected(R.OWNERSHIP_UNVERIFIED)

        except (ValueError, PermissionError, RuntimeError):
            return rejected(R.OWNERSHIP_UNVERIFIED)

        if remediation.state is S.REQUIRES_RECONCILIATION:
            return result(
                O.RECONCILIATION_REQUIRED,
                R.RECONCILIATION_REQUIRED,
                recorded_state=remediation.state,
                history_entries=len(history),
                ownership_reference_verified=True,
            )

        if remediation.state is not S.PREPARED:
            return result(
                O.NON_PREPARED_REFERENCE,
                R.NON_PREPARED_STATE,
                recorded_state=remediation.state,
                history_entries=len(history),
                ownership_reference_verified=True,
            )

        if now-updated >= MAX_REFERENCE_AGE:
            return rejected(R.STALE_REFERENCE)

        try:
            require_operational_generation_capacity(context)

            EventStore._validate_acrr_preparation_baseline(
                connection,
                remediation,
                context,
            )

        except (ValueError, PermissionError, RuntimeError, TypeError):
            return rejected(R.BASELINE_INVALID)

        if telemetry is None:
            return unknown(R.EVIDENCE_UNAVAILABLE)

        if type(telemetry) is not IdentityTelemetryBatch:
            return rejected(R.EVIDENCE_REJECTED)

        try:
            assessment = classify_identity_threats(
                telemetry,
                inventory,
                now,
            )

        except (ValueError, TypeError, RuntimeError):
            return rejected(R.EVIDENCE_REJECTED)

        for flag in (
            "source_provenance_authenticated",
            "external_identity_verified",
            "malicious_intent_established",
            "compromise_confirmed",
            "threat_absence_established",
            "runtime_persistence_performed",
            "event_delivery_performed",
            "remediation_authorized",
            "operationally_authorized",
            "operational_execution_authorized",
        ):
            if getattr(assessment, flag) is not False:
                return rejected(R.UPSTREAM_RESTRICTION_MISMATCH)

        if assessment.human_review_required is not True:
            return rejected(R.UPSTREAM_RESTRICTION_MISMATCH)

        if assessment.status in (
            ClassificationStatus.TELEMETRY_UNKNOWN,
            ClassificationStatus.TELEMETRY_UNAVAILABLE,
        ):
            return unknown(R.EVIDENCE_UNAVAILABLE)

        if assessment.status is (
            ClassificationStatus.NO_RECOGNIZED_INDICATORS
        ):
            return rejected(R.NO_RECOGNIZED_INDICATOR)

        if assessment.status is not (
            ClassificationStatus.INDICATORS_PRESENT
        ):
            return rejected(R.EVIDENCE_REJECTED)

        observations = tuple(
            item
            for item in assessment.observations
            if (
                item.event.event_id == request.event_id
                and item.event.origin_reference
                == request.origin_reference
            )
        )

        if len(observations) != 1:
            return rejected(R.EVIDENCE_BINDING_MISMATCH)

        observation = observations[0]

        if (
            observation.event.subject != request.subject
            or observation.sha256 != request.evidence_sha256
            or event_fingerprint(observation.event)
            != request.evidence_sha256
        ):
            return rejected(R.EVIDENCE_BINDING_MISMATCH)

        if _time(observation.event.observed_at) > observed:
            return rejected(R.FUTURE_REFERENCE)

        indicators = tuple(
            indicator
            for indicator in assessment.indicators
            if indicator.supporting_observation == observation
        )

        if len(indicators) != 1:
            return rejected(R.NO_RECOGNIZED_INDICATOR)

        indicator = indicators[0]

        if (
            indicator.confirmed_threat is not False
            or indicator.malicious_intent_established is not False
            or indicator.operational_execution_authorized is not False
            or indicator.human_review_required is not True
        ):
            return rejected(R.UPSTREAM_RESTRICTION_MISMATCH)

        return result(
            O.REVIEWABLE_REFERENCE,
            R.REFERENCE_ONLY,
            recorded_state=remediation.state,
            requested_action=request.action,
            reference_fingerprint=_reference_fingerprint(
                request, remediation
            ),
            evidence_sha256=request.evidence_sha256,
            history_entries=len(history),
            ownership_reference_verified=True,
            generation_reference_verified=True,
            evidence_reference_verified=True,
        )

    except sqlite3.Error:
        return unknown(R.STORAGE_UNAVAILABLE)

    except (ValueError, TypeError, IndexError, AttributeError):
        return rejected(R.JOURNAL_INVALID)
