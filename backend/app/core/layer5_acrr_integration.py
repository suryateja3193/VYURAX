"""Read-only ACRR remediation reference assessment; never executes remediation."""
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from hashlib import sha256
import json
import sqlite3

from backend.app.models.layer5_application_models import ReferenceBoundary, _exact, _utc, _digest, _identifier, _integer
from backend.app.models.layer5_application_models import _boundary, _copy, PolicyReference
from backend.app.core.layer5_aslfr_integration import COMPONENT_IDS, MAX_AGE, _generation
from backend.app.core.layer5_application_events import classify_application_threats, ThreatOutcome, Availability
from backend.app.core.event_store import EventStore
from backend.app.models.acrr_models import RemediationRecord, RemediationState
from backend.app.core.trust_generation import TrustGenerationContext, validate_remediation_generation, require_operational_generation_capacity
from backend.app.core.operation_ownership import require_operation_claims, restricted_operation_components


@dataclass(frozen=True, slots=True)
class RemediationRequest(ReferenceBoundary):
    remediation_id: str
    component_id: str
    active_component_id: str
    component_generation: int
    active_component_generation: int
    strategy_generation: int
    active_strategy_id: str
    strategy_configuration_digest: str
    policy_version: str
    event_sha256: str
    observed_at: datetime

    def __post_init__(self):
        for value in (self.remediation_id, self.active_strategy_id, self.policy_version):
            _identifier(value)
        a, b = self.component_id, self.active_component_id
        if (type(a) is not str or type(b) is not str or a not in COMPONENT_IDS or b not in COMPONENT_IDS
                or a == b or a.split('-')[1] != b.split('-')[1]):
            raise ValueError('Invalid remediation scope')
        _generation(self.component_generation)
        _generation(self.active_component_generation)
        _integer(self.strategy_generation)
        _digest(self.strategy_configuration_digest)
        _digest(self.event_sha256)
        object.__setattr__(self, 'observed_at', _utc(self.observed_at))


class RemediationOutcome(str, Enum):
    REVIEWABLE_REFERENCE = 'REVIEWABLE_REFERENCE'
    NON_PREPARED_REFERENCE = 'NON_PREPARED_REFERENCE'
    RECONCILIATION_REQUIRED = 'RECONCILIATION_REQUIRED'
    TERMINAL_REFERENCE = 'TERMINAL_REFERENCE'
    REJECTED = 'REJECTED'
    UNKNOWN = 'UNKNOWN'
    UNAVAILABLE = 'UNAVAILABLE'


class RemediationReason(str, Enum):
    REFERENCE_ONLY = 'REFERENCE_ONLY'
    INVALID_REFERENCE = 'INVALID_REFERENCE'
    JOURNAL_MISSING = 'JOURNAL_MISSING'
    JOURNAL_INVALID = 'JOURNAL_INVALID'
    SCOPE_MISMATCH = 'SCOPE_MISMATCH'
    GENERATION_MISMATCH = 'GENERATION_MISMATCH'
    OWNERSHIP_REJECTED = 'OWNERSHIP_REJECTED'
    BASELINE_REJECTED = 'BASELINE_REJECTED'
    EVIDENCE_MISMATCH = 'EVIDENCE_MISMATCH'
    THREAT_UNCERTAIN = 'THREAT_UNCERTAIN'
    THREAT_UNAVAILABLE = 'THREAT_UNAVAILABLE'
    NO_INDICATORS = 'NO_INDICATORS'
    NOT_PREPARED = 'NOT_PREPARED'
    RECONCILIATION = 'RECONCILIATION'
    TERMINAL = 'TERMINAL'
    SNAPSHOT_UNAVAILABLE = 'SNAPSHOT_UNAVAILABLE'


@dataclass(frozen=True, slots=True)
class Layer5RemediationAssessment(ReferenceBoundary):
    outcome: RemediationOutcome
    reason: RemediationReason
    evaluated_at: datetime
    remediation_id: str | None = None
    recorded_state: RemediationState | None = None
    reference_fingerprint: str | None = None
    event_sha256: str | None = None
    history_entries: int = 0
    ownership_reference_verified: bool = False
    generation_reference_verified: bool = False
    remediation_executed: bool = field(default=False, init=False)
    automatic_remediation_authorized: bool = field(default=False, init=False)
    ownership_acquired: bool = field(default=False, init=False)
    trust_restoration_authorized: bool = field(default=False, init=False)
    durable_application_action_idempotency_established: bool = field(default=False, init=False)
    application_component_binding_authenticated: bool = field(default=False, init=False)
    typed_evidence_binding_authenticated: bool = field(default=False, init=False)

    def __post_init__(self):
        _exact(self.outcome, RemediationOutcome)
        _exact(self.reason, RemediationReason)
        object.__setattr__(self, 'evaluated_at', _utc(self.evaluated_at))
        _exact(self.ownership_reference_verified, bool)
        _exact(self.generation_reference_verified, bool)
        if type(self.history_entries) is not int or self.history_entries < 0:
            raise ValueError('Invalid history count')
        if self.outcome is RemediationOutcome.REVIEWABLE_REFERENCE:
            if (self.reason is not RemediationReason.REFERENCE_ONLY or self.recorded_state is not RemediationState.PREPARED
                    or not self.ownership_reference_verified or not self.generation_reference_verified or not self.history_entries):
                raise ValueError('Invalid review reference')
            _identifier(self.remediation_id)
            _digest(self.reference_fingerprint)
            _digest(self.event_sha256)
        elif (self.reason is RemediationReason.REFERENCE_ONLY or self.ownership_reference_verified
              or self.generation_reference_verified or self.reference_fingerprint is not None
              or self.event_sha256 is not None or self.history_entries or self.remediation_id is not None
              or self.recorded_state is not None):
            raise ValueError('Invalid non-review reference')


def assess_layer5_remediation_reference(request, connection, evaluated_at, *, records, envelopes, inventory, expected_inventory_revision,
                                       availability=Availability.AVAILABLE, request_record=None, route=None,
                                       policy_reference=None, policy=None, identity_context=None,
                                       integrity_report=None, integrity_baseline=None):
    """Revalidate a prepared journal, its ownership, generation and advisory evidence.

    Caller owns the read transaction. Application evidence-to-component association is
    supplied by the caller, not authenticated. Never changes the journal or claims.
    """
    now = _utc(evaluated_at)
    O, R = RemediationOutcome, RemediationReason

    def result(outcome, reason):
        return Layer5RemediationAssessment(outcome, reason, now)

    try:
        _exact(request, RemediationRequest)
        _boundary(request)
        r = RemediationRequest(request.remediation_id, request.component_id, request.active_component_id,
                               request.component_generation, request.active_component_generation,
                               request.strategy_generation, request.active_strategy_id,
                               request.strategy_configuration_digest, request.policy_version,
                               request.event_sha256, request.observed_at)
        if not timedelta(0) <= now-r.observed_at < MAX_AGE:
            return result(O.REJECTED, R.INVALID_REFERENCE)
        if (type(connection) is not sqlite3.Connection or not connection.in_transaction
                or connection.row_factory is not sqlite3.Row
                or tuple(connection.execute('PRAGMA query_only').fetchone()) != (1,)
                or tuple(connection.execute('PRAGMA foreign_keys').fetchone()) != (1,)):
            return result(O.UNAVAILABLE, R.SNAPSHOT_UNAVAILABLE)
        try:
            item, history = EventStore._read_validated_remediation(connection, r.remediation_id)
        except (ValueError, TypeError, RuntimeError, KeyError, IndexError):
            return result(O.REJECTED, R.JOURNAL_INVALID)
        if item is None:
            return result(O.UNKNOWN, R.JOURNAL_MISSING)
        _exact(item, RemediationRecord)
        _exact(item.state, RemediationState)
        if type(history) is not tuple or not history:
            return result(O.REJECTED, R.JOURNAL_INVALID)
        form = r.component_id.split('-')[1].lower()
        if (item.remediation_id != r.remediation_id or item.component_id != r.component_id
                or item.active_component_id != r.active_component_id or item.layer_id != 5
                or item.formation != form or item.function != 'application_security_reference'):
            return result(O.REJECTED, R.SCOPE_MISMATCH)
        if not _utc(item.created_at) <= _utc(item.updated_at) <= now:
            return result(O.REJECTED, R.JOURNAL_INVALID)
        if item.state is RemediationState.REQUIRES_RECONCILIATION:
            return result(O.RECONCILIATION_REQUIRED, R.RECONCILIATION)
        if item.state in (RemediationState.COMPLETED, RemediationState.FAILED):
            return result(O.TERMINAL_REFERENCE, R.TERMINAL)
        if item.state is not RemediationState.PREPARED:
            return result(O.NON_PREPARED_REFERENCE, R.NOT_PREPARED)
        if len(history) != 1:
            return result(O.REJECTED, R.JOURNAL_INVALID)
        context = TrustGenerationContext(r.component_id, r.active_component_id, form, 5,
                                         item.function, r.component_generation, r.active_component_generation,
                                         r.strategy_generation, r.active_strategy_id,
                                         r.strategy_configuration_digest, r.policy_version)
        try:
            if validate_remediation_generation(item, context) is not True:
                return result(O.REJECTED, R.GENERATION_MISMATCH)
            require_operational_generation_capacity(context)
        except (ValueError, TypeError, PermissionError, OverflowError):
            return result(O.REJECTED, R.GENERATION_MISMATCH)
        try:
            owned = require_operation_claims(connection, 'ACRR', r.remediation_id)
            if tuple(owned) != (r.component_id,) or restricted_operation_components(connection, (r.active_component_id,)) != set():
                return result(O.REJECTED, R.OWNERSHIP_REJECTED)
        except (PermissionError, ValueError):
            return result(O.REJECTED, R.OWNERSHIP_REJECTED)
        try:
            EventStore._validate_acrr_preparation_baseline(connection, item, context)
        except (PermissionError, ValueError):
            return result(O.REJECTED, R.BASELINE_REJECTED)
        if policy_reference is not None:
            policy_reference = _copy(policy_reference, PolicyReference)
        threat = classify_application_threats(records, envelopes, inventory, expected_inventory_revision, now,
            availability=availability, request_record=request_record, route=route, policy_reference=policy_reference,
            policy=policy, identity_context=identity_context, integrity_report=integrity_report, integrity_baseline=integrity_baseline)
        _boundary(threat)
        if threat.outcome is ThreatOutcome.UNAVAILABLE:
            return result(O.UNAVAILABLE, R.THREAT_UNAVAILABLE)
        if threat.outcome is ThreatOutcome.UNKNOWN:
            return result(O.UNKNOWN, R.THREAT_UNCERTAIN)
        if threat.outcome is ThreatOutcome.REJECTED:
            return result(O.REJECTED, R.THREAT_UNCERTAIN)
        if threat.event_sha256 != r.event_sha256:
            return result(O.REJECTED, R.EVIDENCE_MISMATCH)
        if threat.outcome is not ThreatOutcome.INDICATORS_PRESENT:
            return result(O.REJECTED, R.NO_INDICATORS)
        if (not connection.in_transaction or tuple(connection.execute('PRAGMA query_only').fetchone()) != (1,)
                or tuple(connection.execute('PRAGMA foreign_keys').fetchone()) != (1,)):
            return result(O.UNAVAILABLE, R.SNAPSHOT_UNAVAILABLE)
        # Deterministic review correlation only, not a durable idempotency key.
        payload = ['layer5-acrr-reference-v1', r.remediation_id, item.recovery_id, r.component_id,
                   r.active_component_id, r.component_generation, r.active_component_generation,
                   r.strategy_generation, r.active_strategy_id, r.strategy_configuration_digest,
                   r.policy_version, r.event_sha256, expected_inventory_revision,
                   None if policy_reference is None else [policy_reference.policy_id, policy_reference.policy_revision],
                   list(threat.indicators), item.created_at.isoformat(), item.updated_at.isoformat()]
        fingerprint = sha256(json.dumps(payload, ensure_ascii=True, separators=(',', ':')).encode()).hexdigest()
        return Layer5RemediationAssessment(O.REVIEWABLE_REFERENCE, R.REFERENCE_ONLY, now,
                                           r.remediation_id, item.state, fingerprint, r.event_sha256,
                                           len(history), True, True)
    except (sqlite3.Error, OSError, RuntimeError):
        return result(O.UNAVAILABLE, R.SNAPSHOT_UNAVAILABLE)
    except (ValueError, TypeError, AttributeError, KeyError, IndexError, OverflowError):
        return result(O.REJECTED, R.INVALID_REFERENCE)
