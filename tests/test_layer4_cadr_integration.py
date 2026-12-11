from dataclasses import replace, FrozenInstanceError
from datetime import timedelta
from pathlib import Path
import runpy
import sqlite3

import pytest

from backend.app.core import layer4_cadr_integration as M
from backend.app.core.layer4_endpoint_protection import ProtectionAction
from backend.app.core.layer4_aslfr_integration import RecoveryHealthReference, HealthState
from backend.app.models.layer4_endpoint_models import MAX_REVISION

H = runpy.run_path(str(Path(__file__).with_name('test_layer4_endpoint_threats.py')))
NOW = H['NOW']
A, B = 'L4-PRIMARY-ACTIVE', 'L4-PRIMARY-STANDBY'
O, R = M.RotationOutcome, M.RotationReason


def setup(action=ProtectionAction.PROCESS_EXECUTION_REFERENCE, active=A, standby=B):
    data = H['fixture'](action)
    p = data.pop('policy')
    data['protection_request'] = data.pop('request')
    c = M.RotationStrategyReference('current', 1, active, standby, 0, 1, p, NOW)
    t = replace(c, strategy_id='target', revision=2)
    r = M.RotationRequest('current', 'target', 1, data['envelopes'][0].expected_observation_sha256)
    return dict(data, current_strategy=c, target_strategy=t, request=r,
                active_health=RecoveryHealthReference(active, 0, NOW, HealthState.HEALTHY_REPORTED, True, False),
                standby_health=RecoveryHealthReference(standby, 1, NOW, HealthState.HEALTHY_REPORTED, True, False))


def rows(data):
    c = data['current_strategy']; a, b = c.active_component_id, c.standby_component_id
    form = a.split('-')[1].lower()
    return [(a, 4, form, 'endpoint_workload_reference', 'active', 'healthy', None, 1, c.active_generation, NOW.isoformat()),
            (b, 4, form, 'endpoint_workload_reference', 'standby', 'healthy', a, 1, c.standby_generation, NOW.isoformat())]


@pytest.fixture
def lab(monkeypatch):
    con = sqlite3.connect(':memory:')
    con.execute('PRAGMA foreign_keys=ON')
    con.execute('CREATE TABLE security_components (component_id TEXT PRIMARY KEY, layer_id INTEGER, formation TEXT, function TEXT, role TEXT, status TEXT, standby_for TEXT, config_verified INTEGER, component_generation INTEGER, updated_at TEXT)')
    monkeypatch.setattr(M, 'restricted_operation_components', lambda con, ids: set())
    yield con
    con.close()


def run(con, data, records=None, *, transaction=True, query_only=True, foreign_keys=True):
    if con.in_transaction:
        con.rollback()
    con.execute('PRAGMA query_only=OFF')
    con.execute('PRAGMA foreign_keys='+('ON' if foreign_keys else 'OFF'))
    con.execute('DELETE FROM security_components')
    con.executemany('INSERT INTO security_components VALUES (?,?,?,?,?,?,?,?,?,?)', rows(data) if records is None else records)
    con.commit()
    if query_only:
        con.execute('PRAGMA query_only=ON')
    if transaction:
        con.execute('BEGIN')
    before = con.total_changes
    result = M.assess_layer4_rotation_reference(connection=con, **data)
    assert con.total_changes == before and con.in_transaction == transaction
    assert result.reference_only and result.human_review_required
    for name in ('rotation_executed', 'automatic_rotation_authorized', 'durable_rotation_ownership_acquired',
                 'detached_cadr_engine_execution_verified', 'integrated_health_verified', 'durable_strategy_revision_verified',
                 'operational_rate_limit_verified', 'component_transition_persisted', 'operational_execution_authorized',
                 'operationally_authorized', 'operational_evidence_authenticated'):
        assert getattr(result, name) is False
    return result


@pytest.mark.parametrize('action', list(ProtectionAction))
@pytest.mark.parametrize('formation', ('PRIMARY', 'SECONDARY'))
@pytest.mark.parametrize('reverse', (False, True))
def test_reference(lab, action, formation, reverse):
    a,b = f'L4-{formation}-ACTIVE', f'L4-{formation}-STANDBY'
    if reverse:
        a,b = b,a
    result = run(lab, setup(action,a,b))
    assert (result.outcome, result.reason, result.target_strategy_id, result.proposed_revision) == (O.REVIEWABLE_REFERENCE,R.REFERENCE_ONLY,'target',2)
    assert result.ownership_reference_clear
    with pytest.raises(FrozenInstanceError):
        result.proposed_revision = 3


@pytest.mark.parametrize('field,value', [('strategy_id','bad id'),('revision',0),('revision',True),('active_component_id',B),
    ('standby_component_id','L4-SECONDARY-STANDBY'),('active_generation',-1),('standby_generation',MAX_REVISION+1),
    ('observed_at',NOW.replace(tzinfo=None)),('policy',None)])
def test_strategy_fields(field,value):
    with pytest.raises((ValueError,TypeError)):
        replace(setup()['current_strategy'],**{field:value})


@pytest.mark.parametrize('field,value', [('current_strategy_id','target'),('target_strategy_id','current'),('expected_revision',0),
    ('observation_sha256','invalid'),('attempted_at',[]),('attempted_at',(NOW,NOW)),('attempted_at',(NOW.replace(tzinfo=None),))])
def test_request_fields(field,value):
    with pytest.raises((ValueError,TypeError)):
        replace(setup()['request'],**{field:value})


@pytest.mark.parametrize('mode', ('revision','identity','scope','generation','stale','future','chronology','policy','digest','attempts','future_attempt','tampered','indicator'))
def test_rejections(lab,mode):
    data=setup(); t=data['target_strategy']; r=data['request']
    if mode=='revision': data['target_strategy']=replace(t,revision=3)
    elif mode=='identity': data['target_strategy']=replace(t,strategy_id='other')
    elif mode=='scope': data['target_strategy']=replace(t,active_component_id=B,standby_component_id=A)
    elif mode=='generation': data['target_strategy']=replace(t,active_generation=2)
    elif mode=='stale': data['current_strategy']=replace(data['current_strategy'],observed_at=NOW-timedelta(seconds=300))
    elif mode=='future': data['target_strategy']=replace(t,observed_at=NOW+timedelta(seconds=1))
    elif mode=='chronology': data['target_strategy']=replace(t,observed_at=NOW-timedelta(seconds=1))
    elif mode=='policy': data['target_strategy']=replace(t,policy=replace(t.policy,rules=()))
    elif mode=='digest': data['request']=replace(r,observation_sha256='a'*64)
    elif mode=='attempts': data['request']=replace(r,attempted_at=tuple(NOW-timedelta(seconds=i) for i in range(3)))
    elif mode=='future_attempt': data['request']=replace(r,attempted_at=(NOW+timedelta(seconds=1),))
    elif mode=='tampered': data['envelopes']=(replace(data['envelopes'][0],evidence=b'tampered'),)
    elif mode=='indicator':
        p=replace(t.policy,rules=()); data['target_strategy']=replace(t,policy=p); data['current_strategy']=replace(data['current_strategy'],policy=p)
    result=run(lab,data)
    assert result.outcome is O.REJECTED
    assert result.proposed_revision is None


@pytest.mark.parametrize('side', ('active_health','standby_health'))
@pytest.mark.parametrize('mode', ('unhealthy','unknown','unverified','stale','future','generation'))
def test_health(lab,side,mode):
    data=setup(); h=data[side]
    changes={'unhealthy':dict(state=HealthState.UNHEALTHY_REPORTED),'unknown':dict(state=HealthState.UNKNOWN),
             'unverified':dict(configuration_verified_reported=False),'stale':dict(observed_at=NOW-timedelta(seconds=300)),
             'future':dict(observed_at=NOW+timedelta(seconds=1)),'generation':dict(generation=h.generation+1)}
    data[side]=replace(h,**changes[mode]); result=run(lab,data)
    assert result.outcome is (O.UNKNOWN if mode=='unknown' else O.REJECTED)


@pytest.mark.parametrize('side,index,value', [(0,1,3),(1,2,'secondary'),(1,3,'other'),(0,4,'standby'),(1,5,'degraded'),
    (0,6,B),(1,6,None),(0,7,0),(1,8,2),(0,9,'invalid'),(1,9,(NOW+timedelta(seconds=1)).isoformat())])
def test_snapshot(lab,side,index,value):
    data=setup(); records=[list(x) for x in rows(data)]; records[side][index]=value
    assert run(lab,data,records).outcome is O.REJECTED


@pytest.mark.parametrize('mode', ('transaction','query_only','foreign_keys','ownership','ownership_unknown','missing','old_attempt'))
def test_transaction_and_ownership(lab,monkeypatch,mode):
    data=setup(); opts={}; records=None
    if mode=='transaction': opts['transaction']=False
    elif mode=='query_only': opts['query_only']=False
    elif mode=='foreign_keys': opts['foreign_keys']=False
    elif mode=='ownership': monkeypatch.setattr(M,'restricted_operation_components',lambda con,ids:{ids[0]})
    elif mode=='ownership_unknown': monkeypatch.setattr(M,'restricted_operation_components',lambda con,ids:None)
    elif mode=='missing': records=rows(data)[1:]
    elif mode=='old_attempt': data['request']=replace(data['request'],attempted_at=(NOW-timedelta(seconds=300),NOW-timedelta(seconds=1),NOW))
    expected=O.UNAVAILABLE if mode in ('transaction','query_only','foreign_keys','ownership_unknown') else O.REVIEWABLE_REFERENCE if mode=='old_attempt' else O.REJECTED
    assert run(lab,data,records,**opts).outcome is expected


def test_real_shared_ownership_integration(tmp_path):
    helpers=runpy.run_path(str(Path(__file__).with_name('test_layer3_aslfr_integration.py')))
    path, old_request=helpers['laboratory'](tmp_path)
    con=sqlite3.connect(str(path))
    con.execute('PRAGMA foreign_keys=ON')
    assert con.execute('PRAGMA foreign_keys').fetchone()[0]==1
    con.row_factory=sqlite3.Row
    try:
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
        result=M.assess_layer4_rotation_reference(connection=con,**data)
        assert result.outcome is O.REVIEWABLE_REFERENCE, result
        assert con.total_changes==before and con.in_transaction
        assert not result.operational_execution_authorized
    finally:
        con.close()
