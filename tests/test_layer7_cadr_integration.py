from dataclasses import replace, FrozenInstanceError
from datetime import timedelta
from pathlib import Path
import runpy
import sqlite3
import pytest
from test_layer7_threat_classification import fixture_threat, T as NOW
from backend.app.core import layer7_cadr_integration as M
from backend.app.core.layer7_aslfr_integration import RecoveryHealthReference, HealthState, evidence_fingerprint
from backend.app.models.layer7_infrastructure_models import MAX_REVISION
from backend.app.core.layer7_account_references import Availability
A, B = 'L7-PRIMARY-ACTIVE', 'L7-PRIMARY-STANDBY'

def setup(active=A, standby=B):
    data = fixture_threat(); policy = data.pop('policy')
    data['administrative_request'] = data.pop('request')
    sha = evidence_fingerprint(data['entries'], data['administrative_request'], data['expected_source_reference'], NOW)
    c = M.RotationStrategyReference('current',1,active,standby,0,1,policy,NOW)
    return dict(data, request=M.RotationRequest('current','target',1,sha), current_strategy=c,
                target_strategy=replace(c,strategy_id='target',revision=2),
                active_health=RecoveryHealthReference(active,0,NOW,HealthState.HEALTHY_REPORTED,True,False),
                standby_health=RecoveryHealthReference(standby,1,NOW,HealthState.HEALTHY_REPORTED,True,False))


def rows(data):
    c=data['current_strategy']; a,b=c.active_component_id,c.standby_component_id
    return [(a,7,a.split('-')[1].lower(),'infrastructure_reference','active','healthy',None,1,c.active_generation,NOW.isoformat()),
            (b,7,a.split('-')[1].lower(),'infrastructure_reference','standby','healthy',a,1,c.standby_generation,NOW.isoformat())]

O = M.RotationOutcome

@pytest.fixture
def lab(monkeypatch):
    con=sqlite3.connect(':memory:'); con.execute('PRAGMA foreign_keys=ON')
    con.execute('CREATE TABLE security_components (component_id TEXT PRIMARY KEY, layer_id INTEGER, formation TEXT, function TEXT, role TEXT, status TEXT, standby_for TEXT, config_verified INTEGER, component_generation INTEGER, updated_at TEXT)')
    monkeypatch.setattr(M,'restricted_operation_components',lambda con, ids:set())
    yield con
    con.close()


def run(con,data,records=None,query_only=True,transaction=True,foreign_keys=True):
    if con.in_transaction: con.rollback()
    con.execute('PRAGMA query_only=OFF'); con.execute('PRAGMA foreign_keys='+('ON' if foreign_keys else 'OFF'))
    con.execute('DELETE FROM security_components')
    con.executemany('INSERT INTO security_components VALUES (?,?,?,?,?,?,?,?,?,?)',rows(data) if records is None else records)
    con.commit()
    if query_only: con.execute('PRAGMA query_only=ON')
    if transaction: con.execute('BEGIN')
    before=con.total_changes
    result=M.assess_layer7_rotation_reference(connection=con,**data)
    assert con.total_changes==before and con.in_transaction==transaction
    assert result.reference_only and result.human_review_required
    for name in ('rotation_executed','automatic_rotation_authorized','durable_rotation_ownership_acquired','operational_rate_limit_verified','operational_execution_authorized','infrastructure_component_binding_authenticated','component_transition_persisted','integrated_health_verified','privileged_access_granted'):
        assert getattr(result,name) is False
    return result


@pytest.mark.parametrize('formation',('PRIMARY','SECONDARY'))
@pytest.mark.parametrize('reverse',(False,True))
def test_reference(lab,formation,reverse):
    a,b=f'L7-{formation}-ACTIVE',f'L7-{formation}-STANDBY'
    if reverse: a,b=b,a
    r=run(lab,setup(a,b)); assert r.outcome is O.REVIEWABLE_REFERENCE and r.ownership_reference_clear
    with pytest.raises(FrozenInstanceError): r.ownership_reference_clear=False


@pytest.mark.parametrize('field,value,outcome',[
    ('event_availability',Availability.UNAVAILABLE,O.UNAVAILABLE),('entries',None,O.UNKNOWN),
    ('expected_source_reference','wrong',O.REJECTED),('expected_inventory_revision',99,O.REJECTED),
    ('session',None,O.UNKNOWN),('boundary',None,O.UNKNOWN),('current_configuration',None,O.UNKNOWN)])
def test_classification(lab,field,value,outcome):
    d=setup(); d[field]=value; assert run(lab,d).outcome is outcome


@pytest.mark.parametrize('side',('active_health','standby_health'))
@pytest.mark.parametrize('mode',('unknown','stale','future','generation','tampered'))
def test_health(lab,side,mode):
    d=setup(); h=d[side]
    if mode=='unknown': h=replace(h,state=HealthState.UNKNOWN)
    elif mode=='stale': h=replace(h,observed_at=NOW-timedelta(seconds=300))
    elif mode=='future': h=replace(h,observed_at=NOW+timedelta(seconds=1))
    elif mode=='generation': h=replace(h,generation=h.generation+2)
    else: object.__setattr__(h,'operational_execution_authorized',True)
    d[side]=h; assert run(lab,d).outcome is (O.UNKNOWN if mode=='unknown' else O.REJECTED)


@pytest.mark.parametrize('idx,value',[(1,6),(2,'secondary'),(3,''),(4,'other'),(5,'other'),(6,'other'),(7,0),(8,99),(9,(NOW+timedelta(seconds=1)).isoformat())])
def test_registry(lab,idx,value):
    d=setup(); records=rows(d); r=list(records[1]); r[idx]=value; records[1]=tuple(r)
    assert run(lab,d,records).outcome is O.REJECTED


@pytest.mark.parametrize('field',('query_only','transaction','foreign_keys'))
def test_snapshot(lab,field):
    assert run(lab,setup(),**{field:False}).outcome is O.UNAVAILABLE


@pytest.mark.parametrize('mode',('restricted','invalid','error'))
def test_ownership(lab,monkeypatch,mode):
    def ownership(con,ids):
        if mode=='error': raise RuntimeError('Unavailable')
        return {ids[0]} if mode=='restricted' else {'L3-PRIMARY-ACTIVE'}
    monkeypatch.setattr(M,'restricted_operation_components',ownership)
    assert run(lab,setup()).outcome is (O.REJECTED if mode=='restricted' else O.UNAVAILABLE)


def test_evidence_mismatch(lab):
    d=setup(); d['request']=replace(d['request'],event_sha256='0'*64)
    assert run(lab,d).outcome is O.REJECTED


@pytest.mark.parametrize('mode',('policy','revision','strategy','health','indicator','attempts','future_attempt'))
def test_rotation_rejections(lab,mode):
    d=setup(); c,t,r=d['current_strategy'],d['target_strategy'],d['request']
    if mode=='policy': d['target_strategy']=replace(t,policy=replace(t.policy,rules=()))
    elif mode=='revision': d['target_strategy']=replace(t,revision=3)
    elif mode=='strategy': d['target_strategy']=replace(t,strategy_id='other')
    elif mode=='health': d['active_health']=replace(d['active_health'],state=HealthState.UNHEALTHY_REPORTED)
    elif mode=='indicator': d['current_configuration']=replace(d['current_configuration'],reported_sha256='b'*64)
    elif mode=='attempts': d['request']=replace(r,attempted_at=tuple(NOW-timedelta(seconds=i) for i in range(3)))
    else: d['request']=replace(r,attempted_at=(NOW+timedelta(seconds=1),))
    assert run(lab,d).outcome is O.REJECTED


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
        result=M.assess_layer7_rotation_reference(connection=con,**data)
        assert result.outcome is O.REVIEWABLE_REFERENCE, result
        assert con.total_changes==before and con.in_transaction
        assert not result.operational_execution_authorized
    finally:
        con.close()
