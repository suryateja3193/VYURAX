import asyncio
import json
import subprocess
from pathlib import Path
import pytest
from backend.app.core.ai_monitoring import ai_monitoring_snapshot

ROOT = Path(__file__).resolve().parents[1]
PATH = '/api/v1/monitoring/ai'
KEY = ((b'x-api-key', b'synthetic-test-key'),)


def test_default_snapshot():
    a, b = ai_monitoring_snapshot(), ai_monitoring_snapshot()
    assert a == b and a is not b
    assert a['available_reference_providers'] == 2 and a['risk'] == 'unknown'
    assert all(a[k] is True for k in ('read_only','reference_only','human_review_required'))
    assert all(a[k] is False for k in ('provider_enabled','runtime_inference_connected','audit_ledger_connected','live_telemetry_connected','human_approval_verified','operational_execution_authorized','source_provenance_authenticated','external_transmission_authorized','real_incident_model_validated','production_readiness_established'))


@pytest.mark.parametrize('headers', [(), ((b'x-api-key',b'incorrect'),), KEY+KEY])
def test_unauthorized(headers):
    from backend.app.main import create_app
    from test_layer8_monitoring import run_request
    status, h, _ = run_request(create_app(monitoring_api_key='synthetic-test-key'),PATH,headers=headers)
    assert status == 401 and h['cache-control'] == 'no-store'


@pytest.mark.parametrize('method', ['POST','PUT','PATCH','DELETE'])
def test_mutating_methods(method):
    from backend.app.main import create_app
    from test_layer8_monitoring import run_request
    status, _, _ = run_request(create_app(monitoring_api_key='synthetic-test-key'),PATH,method=method,headers=KEY)
    assert status == 405


def test_runtime(tmp_path):
    from backend.app.runtime import create_runtime_app
    from test_layer8_monitoring import request
    import sqlite3
    db = tmp_path/'ai-monitoring.sqlite3'
    async def scenario():
        app = create_runtime_app(database_path=db,event_shared_secret=b'r'*32,monitoring_api_key='synthetic-test-key')
        async with app.router.lifespan_context(app):
            with sqlite3.connect(db) as con:
                before = con.execute('SELECT * FROM security_components ORDER BY component_id').fetchall()
                schemas = con.execute('SELECT name FROM sqlite_schema ORDER BY name').fetchall()
            code, h, body = await request(app,PATH,headers=KEY)
            assert code == 200 and h['cache-control'] == 'no-store'
            assert json.loads(body)==ai_monitoring_snapshot() and b'synthetic-test-key' not in body
            with sqlite3.connect(db) as con:
                assert con.execute('SELECT * FROM security_components ORDER BY component_id').fetchall()==before
                assert con.execute('SELECT name FROM sqlite_schema ORDER BY name').fetchall()==schemas
            for n in range(1,9):
                code, _, _ = await request(app,f'/api/v1/monitoring/layer{n}',headers=KEY)
                assert code == 200
    asyncio.run(asyncio.wait_for(scenario(),timeout=30))


def test_dashboard_integration():
    html = (ROOT/'frontend/index.html').read_text()
    assert html.count('id="aiMonitoringPanel"')==1 and html.count('["ai", renderAI]')==1
    assert 'clearLayer8Monitoring(message);\n    clearAIMonitoring(message);' in html
    renderer = html.split('// BEGIN AI MONITORING',1)[1].split('// END AI MONITORING',1)[0]
    harness = '''const assert = require('node:assert/strict');
const node = {textContent:''}; function $(id) { assert.equal(id,'aiMonitoringStatus'); return node; }
'''
    checks = '''renderAI(sample); assert.ok(node.textContent.includes('Provider disabled'));
clearAIMonitoring('Authentication failed.'); assert.equal(node.textContent,'Authentication failed.');
assert.throws(()=>renderAI({...sample,operational_execution_authorized:true}));
assert.ok(node.textContent.includes('Invalid'));
assert.throws(()=>renderAI({...sample,raw_evidence:'private'}));
assert.throws(()=>renderAI({...sample,provider_enabled:true}));
renderAI(sample); assert.ok(node.textContent.includes('Provider disabled'));'''
    subprocess.run(['node','-'],input=harness+renderer+'\nconst sample='+json.dumps(ai_monitoring_snapshot())+';\n'+checks,text=True,check=True,timeout=20)
