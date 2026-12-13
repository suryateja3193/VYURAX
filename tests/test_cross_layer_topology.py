import asyncio
from dataclasses import FrozenInstanceError
import sqlite3
from contextlib import closing
import pytest
from backend.app.core.cross_layer_topology import assess_topology, read_topology, TopologyState as S


def registry():
    rows = []
    for layer in range(1, 9):
        for formation in ('primary', 'secondary'):
            prefix = f'L{layer}-{formation.upper()}'
            rows.extend(((prefix+'-ACTIVE',layer,formation,'reference','active','healthy',None,1,0),
                         (prefix+'-STANDBY',layer,formation,'reference','standby','healthy',prefix+'-ACTIVE',1,0)))
    return tuple(rows)


def changed(index, field, value):
    rows = list(registry()); row = list(rows[index]); row[field] = value; rows[index] = tuple(row)
    return tuple(rows)


def test_complete():
    result = assess_topology(registry())
    assert (result.state, result.reported_count, result.consistent_pairs) == (S.CONSISTENT_REFERENCE,32,16)
    assert result.reference_only and result.human_review_required
    assert not result.operational_health_verified and not result.operational_execution_authorized and not result.production_readiness_established
    with pytest.raises(FrozenInstanceError):
        result.operational_execution_authorized = True


@pytest.mark.parametrize('index',range(0,32,4))
def test_missing_layer_member(index):
    rows = registry(); result = assess_topology(rows[:index]+rows[index+1:])
    assert (result.state,result.reported_count,result.consistent_pairs) == (S.INCOMPLETE,31,15)


@pytest.mark.parametrize('field,value',[(0,'foreign'),(1,True),(1,8),(2,'secondary'),(3,''),(4,'other'),(5,'invalid'),(6,'L1-PRIMARY-STANDBY'),(7,True),(7,2),(8,-1),(8,2**63)])
def test_invalid_active(field,value):
    assert assess_topology(changed(0,field,value)).state is S.CONFLICTING


@pytest.mark.parametrize('field,value',[(3,'different'),(4,'active'),(6,'L2-PRIMARY-ACTIVE'),(6,'L1-SECONDARY-ACTIVE'),(6,'L1-PRIMARY-STANDBY'),(6,None)])
def test_pair_conflict(field,value):
    assert assess_topology(changed(1,field,value)).state is S.CONFLICTING


def test_duplicate_identity():
    rows = registry(); assert assess_topology(rows[:-1]+(rows[0],)).state is S.CONFLICTING


def test_current_roles_may_reverse():
    rows = list(registry()); a,b = list(rows[0]),list(rows[1]); a[4],a[6],b[4],b[6]='standby',b[0],'active',None
    rows[:2]=[tuple(a),tuple(b)]; assert assess_topology(tuple(rows)).state is S.CONSISTENT_REFERENCE


def test_no_health_inference():
    result = assess_topology(changed(0,5,'fenced'))
    assert result.state is S.CONSISTENT_REFERENCE and not result.operational_health_verified


@pytest.mark.parametrize('mode',('missing_transaction','missing_query_only','missing_foreign_keys','missing_table'))
def test_unavailable(mode):
    with closing(sqlite3.connect(':memory:')) as con:
        con.execute('PRAGMA foreign_keys='+('OFF' if mode=='missing_foreign_keys' else 'ON'))
        con.execute('PRAGMA query_only='+('OFF' if mode=='missing_query_only' else 'ON'))
        if mode!='missing_transaction': con.execute('BEGIN')
        assert read_topology(con).state is S.UNAVAILABLE


def test_real_runtime_registry(tmp_path):
    from backend.app.runtime import create_runtime_app
    path=tmp_path/'cross-topology.sqlite3'
    async def scenario():
        app=create_runtime_app(database_path=path,event_shared_secret=b'r'*32,monitoring_api_key='synthetic-test-key')
        async with app.router.lifespan_context(app):
            with closing(sqlite3.connect(path.as_uri()+'?mode=ro',uri=True)) as con:
                con.execute('PRAGMA foreign_keys=ON'); con.execute('PRAGMA query_only=ON'); con.execute('BEGIN')
                result=read_topology(con)
                assert result.state is S.CONSISTENT_REFERENCE, result
                assert result.consistent_pairs==16 and result.reported_count==32 and con.total_changes==0 and con.in_transaction
    asyncio.run(asyncio.wait_for(scenario(),timeout=30))
