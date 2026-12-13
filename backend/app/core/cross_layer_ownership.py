"""Cross-layer ownership inventory, without acquisition or execution authority."""
from dataclasses import dataclass, field
from enum import Enum
import sqlite3
from backend.app.core.cross_layer_topology import EXPECTED_IDS, TopologyState, read_topology
from backend.app.core.operation_ownership import restricted_operation_components


class OwnershipState(str, Enum):
    CLEAR_REFERENCE = 'CLEAR_REFERENCE'
    RESTRICTED_REFERENCE = 'RESTRICTED_REFERENCE'
    CONFLICTING = 'CONFLICTING'
    UNAVAILABLE = 'UNAVAILABLE'


@dataclass(frozen=True, slots=True)
class OwnershipAssessment:
    state: OwnershipState
    restricted_count: int = 0
    reference_only: bool = field(default=True, init=False)
    human_review_required: bool = field(default=True, init=False)
    ownership_acquired: bool = field(default=False, init=False)
    operational_execution_authorized: bool = field(default=False, init=False)
    production_readiness_established: bool = field(default=False, init=False)


def _read(connection, scope):
    value = restricted_operation_components(connection, scope)
    if type(value) not in (set, frozenset, tuple, list):
        raise ValueError('Unexpected ownership result')
    if any(type(item) is not str or item not in scope for item in value) or len(set(value)) != len(value):
        raise ValueError('Out-of-scope or duplicate ownership reference')
    return frozenset(value)


def assess_ownership(connection):
    """Compare full and scoped views inside the same caller-owned read transaction."""
    topology = read_topology(connection)
    if topology.state is TopologyState.UNAVAILABLE:
        return OwnershipAssessment(OwnershipState.UNAVAILABLE)
    if topology.state is not TopologyState.CONSISTENT_REFERENCE:
        return OwnershipAssessment(OwnershipState.CONFLICTING)
    try:
        before = connection.total_changes
        full = _read(connection, tuple(sorted(EXPECTED_IDS)))
        union = set()
        for layer in range(1,9):
            for formation in ('PRIMARY','SECONDARY'):
                pair = tuple(sorted(i for i in EXPECTED_IDS if i.startswith(f'L{layer}-{formation}-')))
                result = _read(connection,pair)
                if result != full.intersection(pair):
                    return OwnershipAssessment(OwnershipState.CONFLICTING)
                union.update(result)
        if union != full or not connection.in_transaction or connection.total_changes != before or connection.execute('PRAGMA query_only').fetchone()[0] != 1:
            return OwnershipAssessment(OwnershipState.UNAVAILABLE)
        return OwnershipAssessment(OwnershipState.RESTRICTED_REFERENCE if full else OwnershipState.CLEAR_REFERENCE,len(full))
    except ValueError:
        return OwnershipAssessment(OwnershipState.CONFLICTING)
    except Exception:
        return OwnershipAssessment(OwnershipState.UNAVAILABLE)
