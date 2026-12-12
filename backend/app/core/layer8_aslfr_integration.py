"""Read-only Layer 8 ASLFR recovery reference assessment, never execution."""
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
import sqlite3
import hashlib
import json

from backend.app.models.layer8_critical_asset_models import (
    ReferenceBoundary, exact as _exact, utc as _utc, digest_reference as _digest, MAX_REVISION, detached, AssetScope,
)
from backend.app.core.layer8_threat_classification import classify_asset_threat, ThreatOutcome
from backend.app.core.layer8_asset_events import normalize_asset_events, EventState, Availability
from backend.app.core.operation_ownership import restricted_operation_components

MAX_AGE = timedelta(seconds=300)
COMPONENT_IDS = frozenset(f'L8-{f}-{r}' for f in ('PRIMARY', 'SECONDARY')
                          for r in ('ACTIVE', 'STANDBY'))


def _boundary(value):
    detached(value, type(value))


def evidence_fingerprint(inventory, scope, entries, expected_source_reference, evaluated_at, *, availability=Availability.AVAILABLE):
    """Bind normalized metadata, not authenticated provenance or live asset ownership."""
    batch = normalize_asset_events(inventory, scope, entries, expected_source_reference, evaluated_at, availability=availability)
    if batch.state is not EventState.NORMALIZED_REFERENCE:
        raise ValueError('No validated event references')
    content = [[e.scope.asset.issuer_reference, e.scope.asset.asset_id, e.scope.revision,
                e.source_reference, e.event_reference, e.sequence, e.kind.value,
                e.evidence_digest, e.observed_at.isoformat()] for e in batch.events]
    return hashlib.sha256(b'VYURAX-L8-EVENT-BATCH-v1\x00' + json.dumps(content, separators=(',', ':'), ensure_ascii=True).encode('ascii')).hexdigest()


def _generation(value):
    if type(value) is not int or not 0 <= value <= MAX_REVISION:
        raise ValueError('Invalid generation')


@dataclass(frozen=True, slots=True)
class RecoveryRequest(ReferenceBoundary):
    active_component_id: str
    standby_component_id: str
    active_generation: int
    standby_generation: int
    event_sha256: str

    def __post_init__(self):
        for value in (self.active_component_id, self.standby_component_id):
            if type(value) is not str or value not in COMPONENT_IDS:
                raise ValueError('Invalid Layer 8 component identity')
        if (self.active_component_id == self.standby_component_id or
                self.active_component_id.split('-')[1] != self.standby_component_id.split('-')[1]):
            raise ValueError('Invalid replacement scope')
        _generation(self.active_generation)
        _generation(self.standby_generation)
        _digest(self.event_sha256)


class HealthState(str, Enum):
    HEALTHY_REPORTED = 'HEALTHY_REPORTED'
    UNHEALTHY_REPORTED = 'UNHEALTHY_REPORTED'
    UNKNOWN = 'UNKNOWN'


@dataclass(frozen=True, slots=True)
class RecoveryHealthReference(ReferenceBoundary):
    component_id: str
    generation: int
    observed_at: datetime
    state: HealthState
    configuration_verified_reported: bool
    fencing_reference_reported: bool

    def __post_init__(self):
        if type(self.component_id) is not str or self.component_id not in COMPONENT_IDS:
            raise ValueError('Invalid component identity')
        _generation(self.generation)
        object.__setattr__(self, 'observed_at', _utc(self.observed_at))
        _exact(self.state, HealthState)
        _exact(self.configuration_verified_reported, bool)
        _exact(self.fencing_reference_reported, bool)


class RecoveryOutcome(str, Enum):
    REVIEWABLE_REFERENCE = 'REVIEWABLE_REFERENCE'
    REJECTED = 'REJECTED'
    UNKNOWN = 'UNKNOWN'
    UNAVAILABLE = 'UNAVAILABLE'


class RecoveryReason(str, Enum):
    REFERENCE_ONLY = 'REFERENCE_ONLY'
    INVALID_REFERENCE = 'INVALID_REFERENCE'
    THREAT_UNCERTAIN = 'THREAT_UNCERTAIN'
    THREAT_UNAVAILABLE = 'THREAT_UNAVAILABLE'
    NO_INDICATOR = 'NO_INDICATOR'
    EVIDENCE_MISMATCH = 'EVIDENCE_MISMATCH'
    HEALTH_UNKNOWN = 'HEALTH_UNKNOWN'
    HEALTH_REJECTED = 'HEALTH_REJECTED'
    SNAPSHOT_UNAVAILABLE = 'SNAPSHOT_UNAVAILABLE'
    COMPONENT_MISMATCH = 'COMPONENT_MISMATCH'
    OWNERSHIP_RESTRICTED = 'OWNERSHIP_RESTRICTED'
    GENERATION_EXHAUSTED = 'GENERATION_EXHAUSTED'


@dataclass(frozen=True, slots=True)
class Layer8RecoveryAssessment(ReferenceBoundary):
    outcome: RecoveryOutcome
    reason: RecoveryReason
    evaluated_at: datetime
    active_component_id: str | None = None
    standby_component_id: str | None = None
    proposed_generation: int | None = None
    event_sha256: str | None = None
    ownership_reference_clear: bool = field(default=False)
    asset_component_binding_authenticated: bool = field(default=False, init=False)
    ownership_acquired: bool = field(default=False, init=False)
    external_fencing_verified: bool = field(default=False, init=False)
    integrated_health_verified: bool = field(default=False, init=False)
    component_transition_persisted: bool = field(default=False, init=False)
    automatic_recovery_authorized: bool = field(default=False, init=False)

    def __post_init__(self):
        _exact(self.outcome, RecoveryOutcome)
        _exact(self.reason, RecoveryReason)
        object.__setattr__(self, 'evaluated_at', _utc(self.evaluated_at))
        _exact(self.ownership_reference_clear, bool)
        if self.outcome is RecoveryOutcome.REVIEWABLE_REFERENCE:
            if self.reason is not RecoveryReason.REFERENCE_ONLY or self.ownership_reference_clear is not True:
                raise ValueError('Inconsistent review reference')
            RecoveryRequest(self.active_component_id, self.standby_component_id, 0, 0, self.event_sha256)
            _generation(self.proposed_generation)
            if self.proposed_generation == 0:
                raise ValueError('Invalid proposed generation')
        elif (self.reason is RecoveryReason.REFERENCE_ONLY or self.ownership_reference_clear or
              any(x is not None for x in (self.active_component_id, self.standby_component_id,
                                           self.proposed_generation, self.event_sha256))):
            raise ValueError('Invalid non-reviewable reference')


def _component(connection, identity):
    rows = connection.execute(
        'SELECT component_id, layer_id, formation, function, role, status, standby_for, '
        'config_verified, component_generation, updated_at FROM security_components WHERE component_id = ?',
        (identity,),
    ).fetchmany(2)
    if len(rows) != 1:
        raise ValueError('Missing or conflicting component reference')
    return tuple(rows[0])


def assess_layer8_recovery_reference(request, connection, active_health, standby_health, evaluated_at, *,
                                     inventory, scope, entries, expected_source_reference,
                                     **classification_inputs):
    """Caller owns a read transaction. Never begin, commit, mutate or execute recovery.

    The current implementation checks reported health and shared ownership, not
    live fencing or integrated health. The event fingerprint is not an authenticated
    asset-to-component binding. Reviewable means only a detached reference.
    """
    now = _utc(evaluated_at)
    O, R = RecoveryOutcome, RecoveryReason

    def result(outcome, reason):
        return Layer8RecoveryAssessment(outcome, reason, now)

    try:
        _exact(request, RecoveryRequest)
        _boundary(request)
        request = RecoveryRequest(request.active_component_id, request.standby_component_id,
                                  request.active_generation, request.standby_generation,
                                  request.event_sha256)
        if type(connection) is not sqlite3.Connection or not connection.in_transaction:
            return result(O.UNAVAILABLE, R.SNAPSHOT_UNAVAILABLE)
        if (tuple(connection.execute('PRAGMA query_only').fetchone()) != (1,) or
                tuple(connection.execute('PRAGMA foreign_keys').fetchone()) != (1,)):
            return result(O.UNAVAILABLE, R.SNAPSHOT_UNAVAILABLE)
        scope = detached(scope, AssetScope)
        threat = classify_asset_threat(inventory, scope, entries, expected_source_reference, now, **classification_inputs)
        _boundary(threat)
        if threat.outcome is ThreatOutcome.UNAVAILABLE:
            return result(O.UNAVAILABLE, R.THREAT_UNAVAILABLE)
        if threat.outcome is ThreatOutcome.UNKNOWN:
            return result(O.UNKNOWN, R.THREAT_UNCERTAIN)
        if threat.outcome is ThreatOutcome.REJECTED:
            return result(O.REJECTED, R.THREAT_UNCERTAIN)
        if threat.outcome is not ThreatOutcome.ADVISORY_INDICATORS:
            return result(O.REJECTED, R.NO_INDICATOR)
        event_sha256 = evidence_fingerprint(inventory, scope, entries, expected_source_reference, now,
                                            availability=classification_inputs.get('event_availability', Availability.AVAILABLE))
        if event_sha256 != request.event_sha256:
            return result(O.REJECTED, R.EVIDENCE_MISMATCH)
        identities = (request.active_component_id, request.standby_component_id)
        for health, identity, generation in zip((active_health, standby_health), identities,
                                                (request.active_generation, request.standby_generation)):
            _exact(health, RecoveryHealthReference)
            _boundary(health)
            health = RecoveryHealthReference(health.component_id, health.generation, health.observed_at,
                                             health.state, health.configuration_verified_reported,
                                             health.fencing_reference_reported)
            if (health.component_id != identity or health.generation != generation or
                    not timedelta(0) <= now - health.observed_at < MAX_AGE):
                return result(O.REJECTED, R.HEALTH_REJECTED)
            if health.state is HealthState.UNKNOWN:
                return result(O.UNKNOWN, R.HEALTH_UNKNOWN)
        if (active_health.state is not HealthState.UNHEALTHY_REPORTED or
                not active_health.fencing_reference_reported or
                standby_health.state is not HealthState.HEALTHY_REPORTED or
                not standby_health.configuration_verified_reported):
            return result(O.REJECTED, R.HEALTH_REJECTED)
        active, standby = (_component(connection, identity) for identity in identities)
        formation = identities[0].split('-')[1].lower()
        for row, identity, role, generation, health in zip(
                (active, standby), identities, ('active', 'standby'),
                (request.active_generation, request.standby_generation), (active_health, standby_health)):
            cid, layer, form, function, observed_role, status, standby_for, config, gen, updated = row
            _generation(gen)
            if (cid != identity or type(layer) is not int or layer != 8 or form != formation or
                    type(function) is not str or not function or observed_role != role or gen != generation or
                    type(config) is not int or config not in (0, 1) or bool(config) != health.configuration_verified_reported):
                return result(O.REJECTED, R.COMPONENT_MISMATCH)
            updated_at = _utc(datetime.fromisoformat(updated))
            if updated_at > health.observed_at or updated_at > now:
                return result(O.REJECTED, R.COMPONENT_MISMATCH)
        if (active[3] != standby[3] or active[6] is not None or standby[6] != identities[0] or
                standby[5] != 'healthy' or active[5] not in ('degraded', 'unavailable', 'failed')):
            return result(O.REJECTED, R.COMPONENT_MISMATCH)
        restricted = restricted_operation_components(connection, tuple(sorted(identities)))
        if type(restricted) is not set or not restricted.issubset(identities):
            return result(O.UNAVAILABLE, R.SNAPSHOT_UNAVAILABLE)
        if restricted:
            return result(O.REJECTED, R.OWNERSHIP_RESTRICTED)
        if (not connection.in_transaction or tuple(connection.execute('PRAGMA query_only').fetchone()) != (1,) or
                tuple(connection.execute('PRAGMA foreign_keys').fetchone()) != (1,)):
            return result(O.UNAVAILABLE, R.SNAPSHOT_UNAVAILABLE)
        if max(active[8], standby[8]) == MAX_REVISION:
            return result(O.REJECTED, R.GENERATION_EXHAUSTED)
        return Layer8RecoveryAssessment(O.REVIEWABLE_REFERENCE, R.REFERENCE_ONLY, now,
                                        *identities, max(active[8], standby[8])+1,
                                        event_sha256, True)
    except (sqlite3.Error, OSError, RuntimeError):
        return result(O.UNAVAILABLE, R.SNAPSHOT_UNAVAILABLE)
    except (ValueError, TypeError, AttributeError, IndexError, KeyError, OverflowError):
        return result(O.REJECTED, R.INVALID_REFERENCE)
