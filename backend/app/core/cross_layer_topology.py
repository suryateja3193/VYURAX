"""Read-only, advisory reconciliation of the eight-layer component registry."""
from dataclasses import dataclass, field
from enum import Enum
import sqlite3


EXPECTED_IDS = frozenset(f'L{layer}-{formation}-{role}'
                         for layer in range(1, 9)
                         for formation in ('PRIMARY', 'SECONDARY')
                         for role in ('ACTIVE', 'STANDBY'))
MAX_GENERATION = 2**63 - 1


class TopologyState(str, Enum):
    CONSISTENT_REFERENCE = 'CONSISTENT_REFERENCE'
    INCOMPLETE = 'INCOMPLETE'
    CONFLICTING = 'CONFLICTING'
    UNAVAILABLE = 'UNAVAILABLE'


@dataclass(frozen=True, slots=True)
class TopologyAssessment:
    state: TopologyState
    reported_count: int = 0
    consistent_pairs: int = 0
    reference_only: bool = field(default=True, init=False)
    human_review_required: bool = field(default=True, init=False)
    operational_execution_authorized: bool = field(default=False, init=False)
    operational_health_verified: bool = field(default=False, init=False)
    production_readiness_established: bool = field(default=False, init=False)


def assess_topology(rows):
    """Evaluate exact scope and current role pairing, not historical ID suffixes."""
    if type(rows) is not tuple or len(rows) > 32:
        return TopologyAssessment(TopologyState.CONFLICTING)
    registry = {}
    pairs = {}
    for row in rows:
        if type(row) is not tuple or len(row) != 9:
            return TopologyAssessment(TopologyState.CONFLICTING)
        identity, layer, formation, function, role, status, standby_for, config, generation = row
        if (type(identity) is not str or identity not in EXPECTED_IDS or identity in registry
                or type(layer) is not int or not 1 <= layer <= 8
                or type(formation) is not str or formation not in ('primary', 'secondary')
                or not identity.startswith(f'L{layer}-{formation.upper()}-')
                or type(function) is not str or not 1 <= len(function) <= 128
                or type(role) is not str or role not in ('active', 'standby')
                or type(status) is not str or status not in ('healthy', 'degraded', 'unavailable', 'suspected_compromise', 'compromised', 'fenced')
                or type(config) is not int or config not in (0, 1)
                or type(generation) is not int or not 0 <= generation <= MAX_GENERATION
                or (role == 'active' and standby_for is not None)
                or (role == 'standby' and (type(standby_for) is not str or standby_for not in EXPECTED_IDS
                    or standby_for == identity or not standby_for.startswith(f'L{layer}-{formation.upper()}-')))):
            return TopologyAssessment(TopologyState.CONFLICTING)
        registry[identity] = row
        pairs.setdefault((layer, formation), []).append(row)
    complete = 0
    for members in pairs.values():
        if len(members) != 2:
            continue
        active = [r for r in members if r[4] == 'active']
        standby = [r for r in members if r[4] == 'standby']
        if len(active) != 1 or len(standby) != 1 or standby[0][6] != active[0][0] or standby[0][3] != active[0][3]:
            return TopologyAssessment(TopologyState.CONFLICTING, len(registry))
        complete += 1
    state = TopologyState.CONSISTENT_REFERENCE if set(registry) == EXPECTED_IDS and complete == 16 else TopologyState.INCOMPLETE
    return TopologyAssessment(state, len(registry), complete)


def read_topology(connection):
    """Require caller-owned query-only transaction; do not mutate the database."""
    try:
        if (type(connection) is not sqlite3.Connection or not connection.in_transaction
                or connection.execute('PRAGMA query_only').fetchone()[0] != 1
                or connection.execute('PRAGMA foreign_keys').fetchone()[0] != 1):
            return TopologyAssessment(TopologyState.UNAVAILABLE)
        before = connection.total_changes
        rows = connection.execute('SELECT component_id,layer_id,formation,function,role,status,standby_for,config_verified,component_generation FROM security_components ORDER BY component_id LIMIT 33').fetchall()
        result = assess_topology(tuple(tuple(row) for row in rows))
        if not connection.in_transaction or connection.total_changes != before:
            return TopologyAssessment(TopologyState.UNAVAILABLE)
        return result
    except (sqlite3.Error, TypeError, ValueError, AttributeError, IndexError):
        return TopologyAssessment(TopologyState.UNAVAILABLE)
