"""Composition regression against the real inherited laboratory journal and readers."""
from contextlib import closing
from itertools import permutations
from pathlib import Path
import runpy
import sqlite3

import pytest
from test_layer8_aslfr_integration import setup as recovery_setup
from test_layer8_cadr_integration import setup as rotation_setup
from test_layer8_acrr_integration import setup as remediation_setup
from backend.app.core import layer8_aslfr_integration as recovery
from backend.app.core import layer8_cadr_integration as rotation
from backend.app.core import layer8_acrr_integration as remediation
from backend.app.models.acrr_models import RemediationState


def snapshot(connection):
    names = [r[0] for r in connection.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
    return {name: sorted((tuple(row) for row in connection.execute('SELECT * FROM "' + name.replace('"', '""') + '"')), key=repr) for name in names}


@pytest.mark.parametrize('order', tuple(permutations(('ASLFR', 'CADR', 'ACRR'))))
def test_cross_scope_references_are_isolated_in_shared_transaction(tmp_path, order):
    helpers = runpy.run_path(str(Path(__file__).with_name('test_layer3_acrr_integration.py')))
    path, _, _ = helpers['laboratory'](tmp_path)
    with closing(sqlite3.connect(str(path))) as con:
        con.row_factory = sqlite3.Row
        con.execute('PRAGMA foreign_keys=ON')
        con.execute('PRAGMA query_only=ON')
        con.execute('BEGIN')
        item, history = remediation.EventStore._read_validated_remediation(con, 'remediation-1')
        assert item.layer_id == 3 and item.state is RemediationState.PREPARED and len(history) == 1
        assert remediation.require_operation_claims(con, 'ACRR', item.remediation_id) == (item.component_id,)
        before = snapshot(con)
        changes = con.total_changes
        for name in order:
            if name == 'ASLFR':
                data = recovery_setup()
                object.__setattr__(data['request'], 'active_component_id', item.active_component_id)
                result = recovery.assess_layer8_recovery_reference(connection=con, **data)
                assert result.outcome is not recovery.RecoveryOutcome.REVIEWABLE_REFERENCE
                assert not result.recovery_executed and not result.ownership_acquired
            elif name == 'CADR':
                data = rotation_setup()
                object.__setattr__(data['current_strategy'], 'active_component_id', item.active_component_id)
                result = rotation.assess_layer8_rotation_reference(connection=con, **data)
                assert result.outcome is not rotation.RotationOutcome.REVIEWABLE_REFERENCE
                assert not result.rotation_executed and not result.durable_rotation_ownership_acquired
            else:
                result = remediation.assess_layer8_remediation_reference(connection=con, **remediation_setup())
                assert result.reason is remediation.RemediationReason.SCOPE_MISMATCH
                assert not result.remediation_executed and not result.ownership_acquired
            assert result.reference_only and result.human_review_required and not result.operational_execution_authorized
            assert con.total_changes == changes and con.in_transaction
            assert con.execute('PRAGMA query_only').fetchone()[0] == 1
            assert snapshot(con) == before
