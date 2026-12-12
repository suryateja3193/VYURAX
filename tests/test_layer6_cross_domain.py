"""Integrated reference flow; no live collection, mutation or enforcement."""
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
import asyncio
import json
import runpy
import sqlite3

import pytest
from backend.app.core import layer6_data_events as E
from backend.app.core import layer6_data_policy as P
from backend.app.core import layer6_data_protection as G
from backend.app.core import layer6_aslfr_integration as A
from backend.app.core import layer6_cadr_integration as C
from backend.app.core import layer6_acrr_integration as R

HERE = Path(__file__).resolve().parent
EVENT = runpy.run_path(str(HERE/'test_layer6_data_events.py'))
MON = runpy.run_path(str(HERE/'test_layer6_monitoring.py'))
ASLFR = runpy.run_path(str(HERE/'test_layer6_aslfr_integration.py'))
CADR = runpy.run_path(str(HERE/'test_layer6_cadr_integration.py'))
ACRR = runpy.run_path(str(HERE/'test_layer6_acrr_integration.py'))


def project(items, timestamp, mapping=None):
    payload = MON['reader'](mapping, lambda: tuple(items)).snapshot(timestamp)
    MON['restricted'](payload)
    assert payload['snapshot_atomic'] is False
    encoded = json.dumps(payload, sort_keys=True)
    assert EVENT['EVIDENCE'].decode() not in encoded
    return payload, {row['domain']: row for row in payload['assessments']}


def pipeline(kind, indicator=False):
    data, ctx = EVENT['setup'](kind)
    if kind is E.EventKind.ACCESS_POLICY:
        if indicator:
            ctx['policy'] = replace(ctx['policy'], rules=())
        access = data['envelopes'][0].event.observation.access
        domain = P.evaluate_data_access_reference(access, ctx['policy'], data['inventory'],
            data['expected_inventory_revision'], data['evaluated_at'], context_assessments=ctx['context_assessments'],
            retention=ctx['retention'], expected_storage_revision=data['envelopes'][0].event.expected_storage_revision)
    else:
        if indicator:
            ctx['integrity'] = replace(ctx['integrity'], reported_sha256='c'*64)
        domain = G.assess_data_protection_reference(ctx['protection'], ctx['integrity'], ctx['baseline'],
            data['inventory'], data['expected_inventory_revision'], ctx['expected_baseline_revision'], data['evaluated_at'])
    batch = E.process_data_events(**data)
    threat = E.classify_data_threat(**data, **ctx)
    return data, ctx, domain, batch, threat


@pytest.mark.parametrize('kind', list(E.EventKind))
@pytest.mark.parametrize('indicator', (False, True))
def test_pipeline_domain_event_threat_monitoring(kind, indicator):
    data, ctx, domain, batch, threat = pipeline(kind, indicator)
    assert batch.outcome is E.EventOutcome.REFERENCE_ACCEPTED
    assert threat.outcome is (E.ThreatOutcome.INDICATORS_PRESENT if indicator else E.ThreatOutcome.NO_RECOGNIZED_INDICATORS)
    name = 'DATA_POLICY' if kind is E.EventKind.ACCESS_POLICY else 'PROTECTION'
    expected = ('DENIED_REFERENCE' if indicator else 'REVIEWABLE_REFERENCE') if name == 'DATA_POLICY' else ('INDICATORS_PRESENT' if indicator else 'MATCH_REPORTED')
    assert domain.outcome.value == expected
    items = (data['inventory'], domain, batch, threat)
    payload, rows = project(items, data['evaluated_at'])
    assert rows[name]['reported_outcome'] == expected
    assert rows['SECURITY_EVENTS']['reported_outcome'] == batch.outcome.value
    assert rows['DATA_THREATS']['reported_outcome'] == threat.outcome.value
    assert all(rows[n]['state'] == 'UNKNOWN' for n in ('ASLFR','CADR','ACRR'))
    assert project(tuple(reversed(items)), data['evaluated_at'])[0] == payload
    for hidden in (threat.event_sha256, 'issuer-a', 'asset-a', 'evidence-a', 'source-a'):
        assert hidden not in json.dumps(payload)


@pytest.mark.parametrize('kind', list(E.EventKind))
@pytest.mark.parametrize('mode', ('bytes', 'fingerprint', 'revision', 'missing_inventory', 'cross_domain'))
def test_mismatched_evidence_cannot_become_positive_projection(kind, mode):
    data, ctx, domain, batch, _ = pipeline(kind, True)
    if mode == 'bytes':
        data['envelopes'] = (replace(data['envelopes'][0], evidence=b'changed'),)
    elif mode == 'fingerprint':
        data['envelopes'] = (replace(data['envelopes'][0], expected_event_sha256='f'*64),)
    elif mode == 'revision':
        data['expected_inventory_revision'] += 1
    elif mode == 'missing_inventory':
        data['inventory'] = None
    else:
        other = E.EventKind.DATA_PROTECTION if kind is E.EventKind.ACCESS_POLICY else E.EventKind.ACCESS_POLICY
        _, ctx = EVENT['setup'](other)
    threat = E.classify_data_threat(**data, **ctx)
    assert threat.outcome in (E.ThreatOutcome.REJECTED,E.ThreatOutcome.UNKNOWN,E.ThreatOutcome.UNAVAILABLE)
    _, rows = project((threat,), data['evaluated_at'])
    assert rows['DATA_THREATS']['reported_outcome'] not in ('INDICATORS_PRESENT','NO_RECOGNIZED_INDICATORS')
    assert rows['ASLFR']['state'] == rows['CADR']['state'] == rows['ACRR']['state'] == 'UNKNOWN'


@pytest.mark.parametrize('kind', list(E.EventKind))
@pytest.mark.parametrize('age', (0,299,300,301))
def test_pipeline_freshness_is_not_component_health(kind,age):
    data, _, domain, batch, threat = pipeline(kind, True)
    payload, rows = project((domain,batch,threat), data['evaluated_at']+timedelta(seconds=age))
    expected = 'OFFLINE_REFERENCE' if age < 300 else 'STALE'
    assert rows['DATA_THREATS']['state'] == expected
    assert rows['SECURITY_EVENTS']['state'] == expected
    assert payload['component_inventory']['operational_health_verified'] is False
    assert payload['component_inventory']['evidence_freshness_verified'] is False


@pytest.mark.parametrize('kind', list(E.EventKind))
def test_conflicting_threat_reports_do_not_erase_other_domains(kind):
    data, _, domain, batch, threat = pipeline(kind, True)
    _, _, _, _, contrary = pipeline(kind, False)
    _, rows = project((domain,batch,threat,contrary), data['evaluated_at'])
    assert rows['DATA_THREATS']['state'] == 'CONFLICTING'
    assert rows['DATA_THREATS']['reported_outcome'] is None
    assert rows['SECURITY_EVENTS']['reported_outcome'] == 'REFERENCE_ACCEPTED'


@pytest.mark.parametrize('layer', (1,2,3,4,5,7,8))
def test_other_layer_components_do_not_enter_data_projection(layer):
    data, _, domain, batch, threat = pipeline(E.EventKind.ACCESS_POLICY)
    mapping = MON['registry']()
    baseline = project((domain,batch,threat),data['evaluated_at'],mapping)[0]
    mixed = dict(mapping)
    for key, component in mapping.items():
        foreign = key.replace('L6-',f'L{layer}-',1)
        partner = component.standby_for
        mixed[foreign] = replace(component,component_id=foreign,layer_id=layer,
            standby_for=None if partner is None else partner.replace('L6-',f'L{layer}-',1))
    assert project((domain,batch,threat),data['evaluated_at'],mixed)[0] == baseline


@pytest.mark.parametrize('mode', ('recovery','rotation'))
def test_real_ownership_pipeline_projection(tmp_path,mode):
    helpers=runpy.run_path(str(HERE/'test_layer3_aslfr_integration.py'))
    path, old_request=helpers['laboratory'](tmp_path)
    h=ASLFR if mode=='recovery' else CADR
    data=h['setup']()
    with sqlite3.connect(str(path)) as con:
        con.row_factory=sqlite3.Row
        con.execute('PRAGMA foreign_keys=ON')
        columns=tuple(row[1] for row in con.execute('PRAGMA table_info(security_components)'))
        required=('component_id','layer_id','formation','function','role','status','standby_for','config_verified','component_generation','updated_at')
        assert set(required)<=set(columns)
        for record, old_id in zip(h['rows'](data),(old_request.active_component_id,old_request.standby_component_id)):
            old=con.execute('SELECT * FROM security_components WHERE component_id=?',(old_id,)).fetchone()
            assert old is not None
            payload=dict(zip(columns,old)); payload.update(dict(zip(required,record)))
            if con.execute('SELECT 1 FROM security_components WHERE component_id=?',(record[0],)).fetchone():
                con.execute('UPDATE security_components SET '+','.join(f'"{name}"=?' for name in required[1:])+' WHERE component_id=?',(*record[1:],record[0]))
            else:
                con.execute('INSERT INTO security_components ('+','.join(f'"{name}"' for name in columns)+') VALUES ('+','.join('?' for _ in columns)+')',tuple(payload[name] for name in columns))
        con.commit(); con.execute('PRAGMA query_only=ON'); con.execute('BEGIN')
        before=list(con.iterdump()); changes=con.total_changes
        evaluate=A.assess_layer6_recovery_reference if mode=='recovery' else C.assess_layer6_rotation_reference
        result=evaluate(connection=con,**data)
        assert result.outcome.value=='REVIEWABLE_REFERENCE',result
        _, rows=project((result,),data['evaluated_at'])
        assert rows['ASLFR' if mode=='recovery' else 'CADR']['reported_outcome']=='REVIEWABLE_REFERENCE'
        assert rows['ACRR']['state']=='UNKNOWN'
        assert con.total_changes==changes and con.in_transaction and list(con.iterdump())==before
    con.close()


@pytest.mark.parametrize('layer', (1,2,3,4,5))
def test_real_runtime_cross_layer_read_only(tmp_path,layer):
    db=tmp_path/'isolated-cross-domain.sqlite3'
    async def scenario():
        from backend.app.runtime import create_runtime_app
        app=create_runtime_app(database_path=db,event_shared_secret=b'r'*32,monitoring_api_key='synthetic-test-key')
        async with app.router.lifespan_context(app):
            headers=((b'x-api-key',b'synthetic-test-key'),)
            path=f'/api/v1/monitoring/layer{layer}'
            def state():
                with sqlite3.connect(str(db)) as con:
                    return list(con.iterdump())
            before=state()
            for endpoint in (path,MON['PATH']):
                status, response_headers, body=await MON['request'](app,endpoint,headers=headers)
                assert status==200 and response_headers['cache-control']=='no-store'
                assert b'synthetic-test-key' not in body
                if endpoint==MON['PATH']:
                    payload=json.loads(body); MON['restricted'](payload)
                    assert payload['layer_id']==6 and payload['component_inventory']['reported_count']==4
                    assert all(x['state']=='UNKNOWN' for x in payload['assessments'])
                status, _, _=await MON['request'](app,endpoint,headers=((b'x-api-key',b'incorrect'),))
                assert status==401
            assert state()==before
    asyncio.run(asyncio.wait_for(scenario(),timeout=30))


def test_real_remediation_pipeline_projection():
    """Actual inherited readers with a detached Layer 6 SQLite fixture."""
    from dataclasses import asdict
    con=sqlite3.connect(':memory:')
    con.row_factory=sqlite3.Row
    con.execute('PRAGMA foreign_keys=ON')
    try:
        con.executescript('''
        CREATE TABLE security_components (component_id TEXT PRIMARY KEY, layer_id INTEGER, formation TEXT,
          function TEXT, role TEXT, status TEXT, standby_for TEXT, config_verified INTEGER,
          component_generation INTEGER, updated_at TEXT);
        CREATE TABLE recovery_journal (recovery_id TEXT PRIMARY KEY, state TEXT, active_component_id TEXT,
          standby_component_id TEXT, formation TEXT, layer_id INTEGER, previous_status TEXT);
        CREATE TABLE defensive_strategy_revisions (formation TEXT, layer_id INTEGER, strategy_generation INTEGER,
          active_strategy_id TEXT, configuration_digest TEXT, PRIMARY KEY(formation,layer_id));
        CREATE TABLE remediation_journal (remediation_id TEXT PRIMARY KEY, recovery_id TEXT, component_id TEXT,
          active_component_id TEXT, formation TEXT, layer_id INTEGER, function TEXT, state TEXT,
          component_generation INTEGER, active_component_generation INTEGER, strategy_generation INTEGER,
          policy_version TEXT, reason TEXT, created_at TEXT, updated_at TEXT, completed_at TEXT, failure_reason TEXT);
        CREATE TABLE remediation_state_history (remediation_id TEXT REFERENCES remediation_journal(remediation_id),
          transition_sequence INTEGER, previous_state TEXT, new_state TEXT, reason TEXT, actor_id TEXT, created_at TEXT,
          PRIMARY KEY(remediation_id,transition_sequence));
        CREATE TABLE component_operation_claims (component_id TEXT PRIMARY KEY, operation_type TEXT,
          recovery_id TEXT, remediation_id TEXT REFERENCES remediation_journal(remediation_id), claimed_at TEXT);
        ''')
        item=ACRR['record'](); data=ACRR['setup'](); stamp=ACRR['NOW'].isoformat()
        con.executemany('INSERT INTO security_components VALUES (?,?,?,?,?,?,?,?,?,?)',
            [(ACRR['A'],6,'primary',item.function,'standby','fenced',ACRR['B'],0,2,stamp),
             (ACRR['B'],6,'primary',item.function,'active','healthy',None,1,3,stamp)])
        con.execute('INSERT INTO recovery_journal VALUES (?,?,?,?,?,?,?)',('recovery-1','COMPLETED',ACRR['A'],ACRR['B'],'primary',6,'compromised'))
        con.execute('INSERT INTO defensive_strategy_revisions VALUES (?,?,?,?,?)',('primary',6,1,'strategy-1','a'*64))
        fields=asdict(item); fields.update(state=item.state.value,created_at=stamp,updated_at=stamp)
        con.execute('INSERT INTO remediation_journal ('+','.join(fields)+') VALUES ('+','.join('?' for _ in fields)+')',tuple(fields.values()))
        con.execute('INSERT INTO remediation_state_history VALUES (?,?,?,?,?,?,?)',
                    (item.remediation_id,1,None,'PREPARED',item.reason,'synthetic-test',stamp))
        con.execute('INSERT INTO component_operation_claims VALUES (?,?,?,?,?)',(ACRR['A'],'ACRR',None,item.remediation_id,stamp))
        con.commit(); con.execute('PRAGMA query_only=ON'); con.execute('BEGIN')
        before=list(con.iterdump()); changes=con.total_changes
        result=ACRR['run'](con,data)
        assert result.outcome is R.RemediationOutcome.REVIEWABLE_REFERENCE, result
        assert result.ownership_reference_verified and result.generation_reference_verified
        assert ACRR['run'](con,data)==result
        _, rows=project((result,), data['evaluated_at'])
        assert rows['ACRR']['reported_outcome']=='REVIEWABLE_REFERENCE'
        assert rows['ASLFR']['state']==rows['CADR']['state']=='UNKNOWN'
        assert result.reference_fingerprint not in json.dumps(rows)
        assert con.total_changes==changes and con.in_transaction and list(con.iterdump())==before
    finally:
        con.close()
