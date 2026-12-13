import asyncio
import sqlite3
import json
from contextlib import closing
import pytest
from backend.app.core.cross_layer_monitoring import assess_monitoring, MonitoringState as S, FALSE_FLAGS
from backend.app.core.cross_layer_topology import EXPECTED_IDS, read_topology, TopologyState


def payloads():
    reports={}
    for layer in range(3,9):
        reports[f'layer{layer}']={'layer_id':layer,'read_only':True,'reference_only':True,'human_review_required':True,
            'snapshot_atomic':False,'verified_live_capabilities':0,**dict.fromkeys(FALSE_FLAGS,False),
            'component_inventory':{'reported_count':4,'components':[{'component_id':i} for i in sorted(EXPECTED_IDS) if i.startswith(f'L{layer}-')]}}
    return reports,{'persisted':{'available':True,'data':{'total':32}}},{'available_sources':6,'total_sources':6}


def test_consistent():
    result=assess_monitoring(*payloads())
    assert (result.state,result.checked_layers,result.reported_components)==(S.CONSISTENT_REFERENCE,6,24)
    assert result.reference_only and result.human_review_required and not result.snapshot_atomic and not result.source_freshness_verified and not result.operational_execution_authorized


@pytest.mark.parametrize('layer',range(3,9))
def test_missing(layer):
    reports,components,health=payloads(); reports.pop(f'layer{layer}')
    assert assess_monitoring(reports,components,health).state is S.INCOMPLETE


@pytest.mark.parametrize('layer',range(3,9))
def test_wrong_layer(layer):
    reports,components,health=payloads(); reports[f'layer{layer}']['layer_id']=1
    assert assess_monitoring(reports,components,health).state is S.CONFLICTING


@pytest.mark.parametrize('flag',FALSE_FLAGS)
def test_authority(flag):
    reports,components,health=payloads(); reports['layer8'][flag]=True
    assert assess_monitoring(reports,components,health).state is S.CONFLICTING


@pytest.mark.parametrize('kind',('duplicate','foreign','missing','bad_count','extra_layer','bad_total','bad_health','unavailable','missing_health','not_atomic'))
def test_inconsistent(kind):
    reports,components,health=payloads(); inv=reports['layer8']['component_inventory']; state=S.CONFLICTING
    if kind=='duplicate': inv['components'][0]=inv['components'][1]
    elif kind=='foreign': inv['components'][0]={'component_id':'L7-PRIMARY-ACTIVE'}
    elif kind=='missing': inv['reported_count']=3; state=S.INCOMPLETE
    elif kind=='bad_count': inv['reported_count']=True
    elif kind=='extra_layer': reports['layer9']={}
    elif kind=='bad_total': components['persisted']['data']['total']=31
    elif kind=='bad_health': health['available_sources']=5; state=S.INCOMPLETE
    elif kind=='unavailable': components['persisted']['available']=False; state=S.UNAVAILABLE
    elif kind=='missing_health': health.pop('total_sources'); state=S.UNAVAILABLE
    elif kind=='not_atomic': reports['layer8']['snapshot_atomic']=True
    assert assess_monitoring(reports,components,health).state is state


def test_real_cross_layer_monitoring(tmp_path):
    from backend.app.runtime import create_runtime_app
    from test_layer8_monitoring import request
    path=tmp_path/'cross-monitoring.sqlite3'
    key=b'synthetic-test-key'
    names=('health','overview','components','formations','aslfr','cadr','events','audit',*(f'layer{i}' for i in range(1,9)))
    def db_state():
        with closing(sqlite3.connect(path.as_uri()+'?mode=ro',uri=True)) as con:
            con.execute('PRAGMA foreign_keys=ON'); con.execute('PRAGMA query_only=ON'); con.execute('BEGIN')
            assert read_topology(con).state is TopologyState.CONSISTENT_REFERENCE
            rows=con.execute('SELECT component_id,layer_id,formation,role,status,standby_for,function,config_verified,component_generation FROM security_components ORDER BY component_id').fetchall()
            journals={n:con.execute('SELECT COUNT(*) FROM '+n).fetchone()[0] for n in ('recovery_journal','remediation_journal','remediation_state_history','component_operation_claims')}
            return rows,journals
    async def scenario():
        app=create_runtime_app(database_path=path,event_shared_secret=b'r'*32,monitoring_api_key=key.decode())
        async with app.router.lifespan_context(app):
            before=db_state(); data={}
            for name in names:
                route='/api/v1/monitoring/'+name
                code,headers,body=await request(app,route,headers=((b'x-api-key',key),))
                assert code==200 and headers.get('cache-control')=='no-store' and key not in body, name
                data[name]=json.loads(body)
                for unauthorized in ((),((b'x-api-key',b'incorrect'),)):
                    code,headers,body=await request(app,route,headers=unauthorized)
                    assert code==401 and headers.get('cache-control')=='no-store' and key not in body, name
                if name in {f'layer{i}' for i in range(3,9)}:
                    for method in ('POST','PUT','PATCH','DELETE'):
                        code,_,_=await request(app,route,method=method,headers=((b'x-api-key',key),))
                        assert code==405,(name,method,code)
            result=assess_monitoring({k:data[k] for k in (f'layer{i}' for i in range(3,9))},data['components'],data['health'])
            assert result.state is S.CONSISTENT_REFERENCE,result
            assert db_state()==before
    asyncio.run(asyncio.wait_for(scenario(),timeout=90))
