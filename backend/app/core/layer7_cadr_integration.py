"""Read-only CADR strategy transition references; no live rotation or authority."""
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
import sqlite3

from backend.app.models.layer7_infrastructure_models import ReferenceBoundary, exact as _exact, utc as _utc, digest_reference as _digest, identifier as _identifier, revision as _integer, MAX_REVISION, detached, AdministrativeRequest
from backend.app.core.layer7_aslfr_integration import COMPONENT_IDS, MAX_AGE, _generation, _component, RecoveryHealthReference, HealthState, _boundary, evidence_fingerprint
from backend.app.core.layer7_privileged_policy import PrivilegedPolicy
from backend.app.core.layer7_threat_classification import classify_privileged_threat, ThreatOutcome
from backend.app.core.layer7_account_references import Availability
from backend.app.core.operation_ownership import restricted_operation_components

MAX_ATTEMPTS = 3


@dataclass(frozen=True, slots=True)
class RotationStrategyReference(ReferenceBoundary):
    strategy_id: str
    revision: int
    active_component_id: str
    standby_component_id: str
    active_generation: int
    standby_generation: int
    policy: PrivilegedPolicy
    observed_at: datetime

    def __post_init__(self):
        _identifier(self.strategy_id)
        _integer(self.revision)
        a, b = self.active_component_id, self.standby_component_id
        if (type(a) is not str or type(b) is not str or a not in COMPONENT_IDS or b not in COMPONENT_IDS
                or a == b or a.split('-')[1] != b.split('-')[1]):
            raise ValueError('Invalid component scope')
        _generation(self.active_generation)
        _generation(self.standby_generation)
        p = self.policy
        _exact(p, PrivilegedPolicy)
        _boundary(p)
        object.__setattr__(self, 'policy', detached(p, PrivilegedPolicy))
        object.__setattr__(self, 'observed_at', _utc(self.observed_at))


@dataclass(frozen=True, slots=True)
class RotationRequest(ReferenceBoundary):
    current_strategy_id: str
    target_strategy_id: str
    expected_revision: int
    event_sha256: str
    attempted_at: tuple[datetime, ...] = ()

    def __post_init__(self):
        _identifier(self.current_strategy_id)
        _identifier(self.target_strategy_id)
        _integer(self.expected_revision)
        _digest(self.event_sha256)
        if self.current_strategy_id == self.target_strategy_id:
            raise ValueError('No strategy change')
        if type(self.attempted_at) is not tuple or len(self.attempted_at) > 256:
            raise ValueError('Invalid attempt references')
        times = tuple(_utc(x) for x in self.attempted_at)
        if len(set(times)) != len(times):
            raise ValueError('Duplicate attempt reference')
        object.__setattr__(self, 'attempted_at', tuple(sorted(times)))


class RotationOutcome(str, Enum):
    REVIEWABLE_REFERENCE = 'REVIEWABLE_REFERENCE'
    REJECTED = 'REJECTED'
    UNKNOWN = 'UNKNOWN'
    UNAVAILABLE = 'UNAVAILABLE'


class RotationReason(str, Enum):
    REFERENCE_ONLY = 'REFERENCE_ONLY'
    INVALID_REFERENCE = 'INVALID_REFERENCE'
    STRATEGY_MISMATCH = 'STRATEGY_MISMATCH'
    POLICY_CHANGED = 'POLICY_CHANGED'
    HEALTH_REJECTED = 'HEALTH_REJECTED'
    HEALTH_UNKNOWN = 'HEALTH_UNKNOWN'
    COMPONENT_MISMATCH = 'COMPONENT_MISMATCH'
    OWNERSHIP_RESTRICTED = 'OWNERSHIP_RESTRICTED'
    SNAPSHOT_UNAVAILABLE = 'SNAPSHOT_UNAVAILABLE'
    ATTEMPT_LIMIT = 'ATTEMPT_LIMIT'
    EVIDENCE_MISMATCH = 'EVIDENCE_MISMATCH'
    THREAT_UNCERTAIN = 'THREAT_UNCERTAIN'
    THREAT_UNAVAILABLE = 'THREAT_UNAVAILABLE'
    INDICATORS_PRESENT = 'INDICATORS_PRESENT'


@dataclass(frozen=True, slots=True)
class Layer7RotationAssessment(ReferenceBoundary):
    outcome: RotationOutcome
    reason: RotationReason
    evaluated_at: datetime
    target_strategy_id: str | None = None
    proposed_revision: int | None = None
    event_sha256: str | None = None
    ownership_reference_clear: bool = False
    rotation_executed: bool = field(default=False, init=False)
    automatic_rotation_authorized: bool = field(default=False, init=False)
    durable_rotation_ownership_acquired: bool = field(default=False, init=False)
    detached_cadr_engine_execution_verified: bool = field(default=False, init=False)
    integrated_health_verified: bool = field(default=False, init=False)
    durable_strategy_revision_verified: bool = field(default=False, init=False)
    operational_rate_limit_verified: bool = field(default=False, init=False)
    infrastructure_component_binding_authenticated: bool = field(default=False, init=False)
    component_transition_persisted: bool = field(default=False, init=False)

    def __post_init__(self):
        _exact(self.outcome, RotationOutcome)
        _exact(self.reason, RotationReason)
        _exact(self.ownership_reference_clear, bool)
        object.__setattr__(self, 'evaluated_at', _utc(self.evaluated_at))
        if self.outcome is RotationOutcome.REVIEWABLE_REFERENCE:
            if self.reason is not RotationReason.REFERENCE_ONLY or not self.ownership_reference_clear:
                raise ValueError('Invalid review reference')
            _identifier(self.target_strategy_id)
            _integer(self.proposed_revision)
            _digest(self.event_sha256)
        elif (self.reason is RotationReason.REFERENCE_ONLY or self.ownership_reference_clear or
              any(x is not None for x in (self.target_strategy_id, self.proposed_revision, self.event_sha256))):
            raise ValueError('Invalid non-review reference')


def _strategy(s):
    _exact(s, RotationStrategyReference)
    _boundary(s)
    return RotationStrategyReference(s.strategy_id, s.revision, s.active_component_id, s.standby_component_id,
                                     s.active_generation, s.standby_generation, s.policy, s.observed_at)


def assess_layer7_rotation_reference(request, connection, current_strategy, target_strategy,
                                     active_health, standby_health, evaluated_at, *, administrative_request, entries, expected_source_reference,
                                     **classification_inputs):
    """Review strategy identity change using privileged-infrastructure reference evidence only.

    Attempt history and strategy revisions are supplied references, not durable
    state. No live rotation, policy change, or authorization is performed.
    """
    now = _utc(evaluated_at)
    O, R = RotationOutcome, RotationReason

    def result(outcome, reason):
        return Layer7RotationAssessment(outcome, reason, now)

    try:
        _exact(request, RotationRequest)
        _boundary(request)
        r = RotationRequest(request.current_strategy_id, request.target_strategy_id, request.expected_revision,
                            request.event_sha256, request.attempted_at)
        c, t = _strategy(current_strategy), _strategy(target_strategy)
        if (c.strategy_id != r.current_strategy_id or t.strategy_id != r.target_strategy_id or
                c.revision != r.expected_revision or c.revision == MAX_REVISION or t.revision != c.revision + 1 or
                (c.active_component_id, c.standby_component_id, c.active_generation, c.standby_generation) !=
                (t.active_component_id, t.standby_component_id, t.active_generation, t.standby_generation) or
                not timedelta(0) <= now-c.observed_at < MAX_AGE or
                not timedelta(0) <= now-t.observed_at < MAX_AGE or t.observed_at < c.observed_at):
            return result(O.REJECTED, R.STRATEGY_MISMATCH)
        if c.policy != t.policy or c.policy.effective_at > c.observed_at:
            return result(O.REJECTED, R.POLICY_CHANGED)
        if any(x > now for x in r.attempted_at):
            return result(O.REJECTED, R.INVALID_REFERENCE)
        if sum(now-x < MAX_AGE for x in r.attempted_at) >= MAX_ATTEMPTS:
            return result(O.REJECTED, R.ATTEMPT_LIMIT)
        if (type(connection) is not sqlite3.Connection or not connection.in_transaction or
                tuple(connection.execute('PRAGMA query_only').fetchone()) != (1,) or
                tuple(connection.execute('PRAGMA foreign_keys').fetchone()) != (1,)):
            return result(O.UNAVAILABLE, R.SNAPSHOT_UNAVAILABLE)
        admin = detached(administrative_request, AdministrativeRequest)
        threat = classify_privileged_threat(entries, admin, expected_source_reference, now, policy=t.policy, **classification_inputs)
        _boundary(threat)
        if threat.outcome is ThreatOutcome.UNAVAILABLE:
            return result(O.UNAVAILABLE, R.THREAT_UNAVAILABLE)
        if threat.outcome is ThreatOutcome.UNKNOWN:
            return result(O.UNKNOWN, R.THREAT_UNCERTAIN)
        if threat.outcome is ThreatOutcome.REJECTED:
            return result(O.REJECTED, R.THREAT_UNCERTAIN)
        event_sha256 = evidence_fingerprint(entries, admin, expected_source_reference, now,
                                            availability=classification_inputs.get('event_availability', Availability.AVAILABLE))
        if event_sha256 != r.event_sha256:
            return result(O.REJECTED, R.EVIDENCE_MISMATCH)
        if threat.outcome is not ThreatOutcome.NO_RECOGNIZED_INDICATORS:
            return result(O.REJECTED, R.INDICATORS_PRESENT)
        ids = (c.active_component_id, c.standby_component_id)
        generations = (c.active_generation, c.standby_generation)
        pair = []
        for h, identity, generation in zip((active_health, standby_health), ids, generations):
            _exact(h, RecoveryHealthReference)
            _boundary(h)
            h = RecoveryHealthReference(h.component_id, h.generation, h.observed_at, h.state,
                                        h.configuration_verified_reported, h.fencing_reference_reported)
            if (h.component_id != identity or h.generation != generation or
                    not timedelta(0) <= now-h.observed_at < MAX_AGE):
                return result(O.REJECTED, R.HEALTH_REJECTED)
            if h.state is HealthState.UNKNOWN:
                return result(O.UNKNOWN, R.HEALTH_UNKNOWN)
            if h.state is not HealthState.HEALTHY_REPORTED or not h.configuration_verified_reported:
                return result(O.REJECTED, R.HEALTH_REJECTED)
            pair.append(h)
        rows = tuple(_component(connection, identity) for identity in ids)
        for row, h, role, parent in zip(rows, pair, ('active', 'standby'), (None, ids[0])):
            cid, layer, form, function, actual_role, status, standby_for, config, gen, updated = row
            _generation(gen)
            if (cid != h.component_id or type(layer) is not int or layer != 7 or form != ids[0].split('-')[1].lower()
                    or type(function) is not str or not function or actual_role != role or status != 'healthy'
                    or standby_for != parent or type(config) is not int or config != 1 or gen != h.generation
                    or _utc(datetime.fromisoformat(updated)) > h.observed_at):
                return result(O.REJECTED, R.COMPONENT_MISMATCH)
        if rows[0][3] != rows[1][3]:
            return result(O.REJECTED, R.COMPONENT_MISMATCH)
        restricted = restricted_operation_components(connection, tuple(sorted(ids)))
        if type(restricted) is not set or not restricted.issubset(ids):
            return result(O.UNAVAILABLE, R.SNAPSHOT_UNAVAILABLE)
        if restricted:
            return result(O.REJECTED, R.OWNERSHIP_RESTRICTED)
        if (not connection.in_transaction or tuple(connection.execute('PRAGMA query_only').fetchone()) != (1,) or
                tuple(connection.execute('PRAGMA foreign_keys').fetchone()) != (1,)):
            return result(O.UNAVAILABLE, R.SNAPSHOT_UNAVAILABLE)
        return Layer7RotationAssessment(O.REVIEWABLE_REFERENCE, R.REFERENCE_ONLY, now, t.strategy_id,
                                        t.revision, r.event_sha256, True)
    except (sqlite3.Error, OSError, RuntimeError):
        return result(O.UNAVAILABLE, R.SNAPSHOT_UNAVAILABLE)
    except (ValueError, TypeError, AttributeError, IndexError, KeyError, OverflowError):
        return result(O.REJECTED, R.INVALID_REFERENCE)
