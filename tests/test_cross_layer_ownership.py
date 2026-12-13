import asyncio
import sqlite3
from contextlib import closing
import pytest
from backend.app.core import cross_layer_ownership as M
from backend.app.core.cross_layer_topology import EXPECTED_IDS
from test_cross_layer_topology import registry


@pytest.fixture
def lab():
    with closing(sqlite3.connect(':memory:')) as con:
        con.execute('PRAGMA foreign_keys=ON')
        con.execute('CREATE TABLE security_components (component_id TEXT,layer_id INTEGER,formation TEXT,function TEXT,role TEXT,status TEXT,standby_for TEXT,config_verified INTEGER,component_generation INTEGER)')
        con.executemany('INSERT INTO security_components VALUES (?,?,?,?,?,?,?,?,?)',registry()); con.commit()
        con.execute('PRAGMA query_only=ON'); con.execute('BEGIN')
        yield con


@pytest.mark.parametrize('restricted',((),('L1-PRIMARY-ACTIVE',),('L8-SECONDARY-STANDBY',),('L3-PRIMARY-ACTIVE','L6-SECONDARY-STANDBY'),tuple(sorted(EXPECTED_IDS))))
def test_scope_consistency(lab,monkeypatch,restricted):
    calls=[]
    def read(con,ids):
        assert con is lab; calls.append(ids); return set(ids).intersection(restricted)
    monkeypatch.setattr(M,'restricted_operation_components',read)
    before=lab.total_changes; result=M.assess_ownership(lab)
    assert result.state is (M.OwnershipState.RESTRICTED_REFERENCE if restricted else M.OwnershipState.CLEAR_REFERENCE)
    assert result.restricted_count==len(restricted) and len(calls)==17 and len(calls[0])==32 and all(len(x)==2 for x in calls[1:])
    assert result.reference_only and result.human_review_required and not result.ownership_acquired and not result.operational_execution_authorized
    assert lab.in_transaction and lab.total_changes==before


@pytest.mark.parametrize('response',(None,'L1-PRIMARY-ACTIVE',{'foreign'},['L1-PRIMARY-ACTIVE','L1-PRIMARY-ACTIVE'],[1]))
def test_malformed_reader(lab,monkeypatch,response):
    monkeypatch.setattr(M,'restricted_operation_components',lambda *_:response)
    assert M.assess_ownership(lab).state is M.OwnershipState.CONFLICTING


def test_full_scope_disagrees_with_pair(lab,monkeypatch):
    monkeypatch.setattr(M,'restricted_operation_components',lambda c,ids:{'L1-PRIMARY-ACTIVE'} if len(ids)==32 else set())
    assert M.assess_ownership(lab).state is M.OwnershipState.CONFLICTING


def test_reader_unavailable(lab,monkeypatch):
    def broken(*args): raise RuntimeError('synthetic confidential value')
    monkeypatch.setattr(M,'restricted_operation_components',broken)
    result=M.assess_ownership(lab)
    assert result.state is M.OwnershipState.UNAVAILABLE and 'confidential' not in repr(result)


def test_no_transaction(lab,monkeypatch):
    lab.rollback()
    def unexpected(*args): pytest.fail('Ownership reader called without transaction')
    monkeypatch.setattr(M,'restricted_operation_components',unexpected)
    assert M.assess_ownership(lab).state is M.OwnershipState.UNAVAILABLE


def test_real_shared_ownership_reader(tmp_path):
    from backend.app.runtime import create_runtime_app
    path=tmp_path/'cross-ownership.sqlite3'
    async def scenario():
        app=create_runtime_app(database_path=path,event_shared_secret=b'r'*32,monitoring_api_key='synthetic-test-key')
        async with app.router.lifespan_context(app):
            with closing(sqlite3.connect(path.as_uri()+'?mode=ro',uri=True)) as con:
                con.row_factory=sqlite3.Row
                con.execute('PRAGMA foreign_keys=ON'); con.execute('PRAGMA query_only=ON'); con.execute('BEGIN')
                before=con.total_changes; result=M.assess_ownership(con)
                assert result.state is M.OwnershipState.CLEAR_REFERENCE, result
                assert result.restricted_count==0 and not result.ownership_acquired and con.total_changes==before and con.in_transaction
    asyncio.run(asyncio.wait_for(scenario(),timeout=30))
