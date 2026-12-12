from dataclasses import replace, FrozenInstanceError
from datetime import timedelta
from pathlib import Path
import runpy
import sqlite3

import pytest

from backend.app.core import layer5_aslfr_integration as M
from backend.app.models.layer5_application_models import MAX_REVISION
from backend.app.core.layer5_application_events import EventKind, Availability

H = runpy.run_path(str(Path(__file__).with_name('test_layer5_application_events.py')))
NOW = H['setup']()[0]['evaluated_at']
A, B = 'L5-PRIMARY-ACTIVE', 'L5-PRIMARY-STANDBY'


def inputs(action=EventKind.REQUEST_POLICY, indicator=True):
    data, context = H['setup'](action)
    if indicator:
        if action is EventKind.REQUEST_POLICY:
            context['policy'] = replace(context['policy'], rules=())
        else:
            report = context['integrity_report']
            context['integrity_report'] = replace(report, configuration=replace(report.configuration, reported_sha256='c'*64))
    data.update(context)
    return data


def setup(data=None, active=A, standby=B, ag=0, sg=1):
    data = inputs() if data is None else data
    request = M.RecoveryRequest(active, standby, ag, sg, data['envelopes'][0].expected_event_sha256)
    health = (M.RecoveryHealthReference(active, ag, NOW, M.HealthState.UNHEALTHY_REPORTED, True, True),
              M.RecoveryHealthReference(standby, sg, NOW, M.HealthState.HEALTHY_REPORTED, True, False))
    return dict(data, request=request, active_health=health[0], standby_health=health[1])


def rows(data):
    r = data['request']
    form = r.active_component_id.split('-')[1].lower()
    return [(r.active_component_id, 5, form, 'application_security_reference', 'active', 'degraded', None, 1,
             r.active_generation, (NOW-timedelta(seconds=1)).isoformat()),
            (r.standby_component_id, 5, form, 'application_security_reference', 'standby', 'healthy',
             r.active_component_id, 1, r.standby_generation, (NOW-timedelta(seconds=1)).isoformat())]


@pytest.fixture
def lab(monkeypatch):
    con = sqlite3.connect(':memory:')
    con.execute('PRAGMA foreign_keys=ON')
    con.execute('CREATE TABLE security_components (component_id TEXT PRIMARY KEY, layer_id INTEGER, formation TEXT, function TEXT, role TEXT, status TEXT, standby_for TEXT, config_verified INTEGER, component_generation INTEGER, updated_at TEXT)')
    monkeypatch.setattr(M, 'restricted_operation_components', lambda connection, ids: set())
    yield con
    con.close()


def run(con, data, records=None, *, query_only=True, transaction=True):
    if con.in_transaction:
        con.rollback()
    con.execute('PRAGMA query_only=OFF')
    con.execute('DELETE FROM security_components')
    con.executemany('INSERT INTO security_components VALUES (?,?,?,?,?,?,?,?,?,?)', rows(data) if records is None else records)
    con.commit()
    if query_only:
        con.execute('PRAGMA query_only=ON')
    if transaction:
        con.execute('BEGIN')
    before = con.total_changes
    result = M.assess_layer5_recovery_reference(connection=con, **data)
    assert con.total_changes == before and con.in_transaction == transaction
    for name in ('recovery_executed', 'ownership_acquired', 'external_fencing_verified', 'integrated_health_verified',
                 'component_transition_persisted', 'automatic_recovery_authorized', 'application_component_binding_authenticated', 'operationally_authorized',
                 'operational_execution_authorized', 'operational_evidence_authenticated', 'live_application_enforcement_verified'):
        assert getattr(result, name) is False
    assert result.reference_only and result.human_review_required
    return result


@pytest.mark.parametrize('action', list(EventKind))
@pytest.mark.parametrize('formation', ('PRIMARY', 'SECONDARY'))
@pytest.mark.parametrize('reverse', (False, True))
def test_reviewable_reference(lab, action, formation, reverse):
    a, b = f'L5-{formation}-ACTIVE', f'L5-{formation}-STANDBY'
    if reverse:
        a, b = b, a
    data = setup(inputs(action), a, b)
    result = run(lab, data)
    assert result.outcome is M.RecoveryOutcome.REVIEWABLE_REFERENCE
    assert (result.active_component_id, result.standby_component_id, result.proposed_generation) == (a,b,2)
    assert result.ownership_reference_clear
    with pytest.raises(FrozenInstanceError):
        result.proposed_generation = 3


@pytest.mark.parametrize('field,value', [('active_component_id','L3-PRIMARY-ACTIVE'),('active_component_id',B),
    ('standby_component_id','L5-SECONDARY-STANDBY'),('standby_component_id',None),('active_generation',True),
    ('active_generation',-1),('standby_generation',MAX_REVISION+1),('event_sha256','invalid')])
def test_request_validation(field,value):
    with pytest.raises((ValueError,TypeError)):
        replace(setup()['request'], **{field:value})


@pytest.mark.parametrize('field,value', [('component_id','L3-PRIMARY-ACTIVE'),('generation',True),('generation',-1),
    ('state','HEALTHY_REPORTED'),('configuration_verified_reported',1),('fencing_reference_reported',0),
    ('observed_at',NOW.replace(tzinfo=None))])
def test_health_validation(field,value):
    with pytest.raises((ValueError,TypeError)):
        replace(setup()['active_health'], **{field:value})


@pytest.mark.parametrize('side', ('active_health','standby_health'))
@pytest.mark.parametrize('mode', ('future','stale','generation','identity','unknown','state','flag'))
def test_health_reference(lab,side,mode):
    data=setup(); h=data[side]; active=side=='active_health'
    changes={'future':dict(observed_at=NOW+timedelta(seconds=1)), 'stale':dict(observed_at=NOW-timedelta(seconds=300)),
             'generation':dict(generation=h.generation+1), 'identity':dict(component_id=B if active else A),
             'unknown':dict(state=M.HealthState.UNKNOWN), 'state':dict(state=M.HealthState.HEALTHY_REPORTED if active else M.HealthState.UNHEALTHY_REPORTED),
             'flag':dict(fencing_reference_reported=False) if active else dict(configuration_verified_reported=False)}
    data[side]=replace(h,**changes[mode]); result=run(lab,data)
    assert result.outcome is (M.RecoveryOutcome.UNKNOWN if mode=='unknown' else M.RecoveryOutcome.REJECTED)


@pytest.mark.parametrize('side,index,value', [(0,1,3),(1,1,4),(0,2,'secondary'),(1,2,'secondary'),
    (0,3,'other'),(0,4,'standby'),(1,4,'active'),(0,5,'healthy'),(1,5,'degraded'),
    (0,6,B),(1,6,None),(0,7,0),(1,7,0),(0,8,2),(1,8,2),(0,9,(NOW+timedelta(seconds=1)).isoformat()),
    (1,9,'invalid')])
def test_snapshot_conflicts(lab,side,index,value):
    data=setup(); records=[list(x) for x in rows(data)]; records[side][index]=value
    assert run(lab,data,records).outcome is M.RecoveryOutcome.REJECTED


@pytest.mark.parametrize('mode', ('missing_active','missing_standby','no_indicator','digest','ownership','no_transaction','writable','generation_exhausted','tampered','ownership_unknown','ownership_error','foreign_keys_off','ownership_invalid','threat_unknown','threat_unavailable'))
def test_fail_closed(lab,monkeypatch,mode):
    data=setup(); records=None; options={}
    if mode=='missing_active': records=rows(data)[1:]
    elif mode=='missing_standby': records=rows(data)[:1]
    elif mode=='no_indicator': data=setup(inputs(indicator=False))
    elif mode=='digest': data['request']=replace(data['request'],event_sha256='a'*64)
    elif mode=='ownership': monkeypatch.setattr(M,'restricted_operation_components',lambda con,ids: {ids[0]})
    elif mode=='ownership_unknown': monkeypatch.setattr(M,'restricted_operation_components',lambda con,ids: None)
    elif mode=='ownership_error':
        def unavailable(con,ids):
            raise RuntimeError('Unavailable ownership snapshot')
        monkeypatch.setattr(M,'restricted_operation_components',unavailable)
    elif mode=='foreign_keys_off':
        lab.execute('PRAGMA foreign_keys=OFF')
    elif mode=='ownership_invalid': monkeypatch.setattr(M,'restricted_operation_components',lambda con,ids: {'L3-PRIMARY-ACTIVE'})
    elif mode=='threat_unknown': data['policy']=None
    elif mode=='threat_unavailable': data['inventory']=None
    elif mode=='no_transaction': options['transaction']=False
    elif mode=='writable': options['query_only']=False
    elif mode=='generation_exhausted': data=setup(ag=MAX_REVISION,sg=MAX_REVISION)
    elif mode=='tampered': data['envelopes']=(replace(data['envelopes'][0],evidence=b'changed'),)
    assert run(lab,data,records,**options).outcome is (M.RecoveryOutcome.UNAVAILABLE if mode in ('no_transaction','writable','ownership_unknown','ownership_error','foreign_keys_off','ownership_invalid','threat_unavailable') else M.RecoveryOutcome.UNKNOWN if mode=='threat_unknown' else M.RecoveryOutcome.REJECTED)


def test_real_shared_ownership_integration(tmp_path):
    """Use the actual inherited ASLFR laboratory schema and ownership reader."""
    helpers=runpy.run_path(str(Path(__file__).with_name('test_layer3_aslfr_integration.py')))
    path, old_request=helpers['laboratory'](tmp_path)
    con=sqlite3.connect(str(path))
    con.row_factory=sqlite3.Row
    try:
        con.execute("PRAGMA foreign_keys=ON")
        assert con.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        columns=tuple(row[1] for row in con.execute('PRAGMA table_info(security_components)'))
        required=('component_id','layer_id','formation','function','role','status','standby_for','config_verified','component_generation','updated_at')
        assert set(required)<=set(columns)
        data=setup()
        for record, old_id in zip(rows(data),(old_request.active_component_id,old_request.standby_component_id)):
            old=con.execute('SELECT * FROM security_components WHERE component_id=?',(old_id,)).fetchone()
            assert old is not None
            payload=dict(zip(columns,old)); payload.update(dict(zip(required,record)))
            if con.execute('SELECT 1 FROM security_components WHERE component_id=?',(record[0],)).fetchone():
                con.execute('UPDATE security_components SET '+','.join(f'"{name}"=?' for name in required[1:])+' WHERE component_id=?',(*record[1:],record[0]))
            else:
                con.execute('INSERT INTO security_components ('+','.join(f'"{name}"' for name in columns)+') VALUES ('+','.join('?' for _ in columns)+')',tuple(payload[name] for name in columns))
        con.commit()
        con.execute('PRAGMA query_only=ON'); con.execute('BEGIN')
        before=con.total_changes
        result=M.assess_layer5_recovery_reference(connection=con,**data)
        assert result.outcome is M.RecoveryOutcome.REVIEWABLE_REFERENCE, result
        assert con.total_changes==before and con.in_transaction
        assert not result.operational_execution_authorized
    finally:
        con.close()
