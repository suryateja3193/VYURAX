from dataclasses import replace, FrozenInstanceError
from datetime import timedelta, datetime, timezone
from pathlib import Path
import runpy
import sqlite3

import pytest

from backend.app.core import layer7_acrr_integration as M
from test_layer7_threat_classification import fixture_threat, T as NOW
from backend.app.core.layer7_aslfr_integration import evidence_fingerprint
from backend.app.core.layer7_account_references import Availability
from backend.app.models.acrr_models import RemediationRecord, RemediationState as S

A, B = 'L7-PRIMARY-ACTIVE', 'L7-PRIMARY-STANDBY'
O, R = M.RemediationOutcome, M.RemediationReason


def setup(indicator=True):
    data = fixture_threat()
    if indicator:
        data['policy'] = replace(data['policy'], rules=())
    data['administrative_request'] = data.pop('request')
    data['evaluated_at'] = NOW
    event_sha = evidence_fingerprint(data['entries'], data['administrative_request'], data['expected_source_reference'], NOW)
    data['request'] = M.RemediationRequest('remediation-1', A, B, 2, 3, 1, 'strategy-1', 'a'*64,
                                          'policy-1', event_sha, NOW)
    return data


def record():
    return RemediationRecord(remediation_id='remediation-1', recovery_id='recovery-1', component_id=A,
                             active_component_id=B, formation='primary', layer_id=7,
                             function='infrastructure_reference', state=S.PREPARED,
                             component_generation=2, active_component_generation=3, strategy_generation=1,
                             policy_version='policy-1', reason='Controlled reference', created_at=NOW,
                             updated_at=NOW, completed_at=None, failure_reason=None)


@pytest.fixture
def lab(monkeypatch):
    con = sqlite3.connect(':memory:')
    con.row_factory = sqlite3.Row
    con.execute('PRAGMA foreign_keys=ON')
    con.execute('PRAGMA query_only=ON')
    con.execute('BEGIN')
    monkeypatch.setattr(M.EventStore, '_read_validated_remediation', staticmethod(lambda c, i: (record(), ({},))))
    monkeypatch.setattr(M.EventStore, '_validate_acrr_preparation_baseline', staticmethod(lambda c, i, x: None))
    monkeypatch.setattr(M, 'require_operation_claims', lambda c, k, i: (A,))
    monkeypatch.setattr(M, 'restricted_operation_components', lambda c, ids: set())
    yield con
    con.close()


def run(con, data):
    before = con.total_changes, con.in_transaction
    result = M.assess_layer7_remediation_reference(connection=con, **data)
    assert before == (con.total_changes, con.in_transaction)
    assert result.reference_only and result.human_review_required
    for name in ('remediation_executed', 'automatic_remediation_authorized', 'ownership_acquired',
                 'trust_restoration_authorized', 'durable_infrastructure_action_idempotency_established',
                 'infrastructure_component_binding_authenticated', 'typed_evidence_binding_authenticated', 'operational_execution_authorized',
                 'operational_evidence_authenticated'):
        assert getattr(result, name) is False
    return result


def test_review(lab):
    data = setup()
    result = run(lab, data)
    assert result.outcome is O.REVIEWABLE_REFERENCE, result
    assert result.ownership_reference_verified and result.generation_reference_verified
    assert result.history_entries == 1 and result == run(lab, data)
    with pytest.raises(FrozenInstanceError):
        result.reason = R.INVALID_REFERENCE


@pytest.mark.parametrize('field,value', [('remediation_id',''),('active_strategy_id',''),('policy_version',''),
    ('component_id','L3-PRIMARY-ACTIVE'),('active_component_id','L7-SECONDARY-STANDBY'),
    ('active_component_id',A),('component_generation',-1),('active_component_generation',True),
    ('strategy_generation',0),('strategy_configuration_digest','bad'),('event_sha256','BAD'),
    ('observed_at',NOW.replace(tzinfo=None))])
def test_request_fields(field, value):
    with pytest.raises((ValueError, TypeError)):
        replace(setup()['request'], **{field:value})


@pytest.mark.parametrize('mode', ('missing','invalid','history_empty','history_extra','scope','future'))
def test_journal(lab, monkeypatch, mode):
    item = record(); history = ({},)
    if mode == 'missing': item, history = None, ()
    elif mode == 'invalid': item = object()
    elif mode == 'history_empty': history = ()
    elif mode == 'history_extra': history = ({}, {})
    elif mode == 'scope': item = replace(item, layer_id=3)
    elif mode == 'future': item = replace(item, updated_at=NOW+timedelta(seconds=1))
    monkeypatch.setattr(M.EventStore, '_read_validated_remediation', staticmethod(lambda c,i:(item,history)))
    result = run(lab,setup())
    assert result.outcome is (O.UNKNOWN if mode == 'missing' else O.REJECTED)
    assert result.reference_fingerprint is None


@pytest.mark.parametrize('field,value', [('component_generation',4),('active_component_generation',4),
    ('strategy_generation',2),('policy_version','other')])
def test_generation_mismatch(lab, field, value):
    data = setup(); data['request'] = replace(data['request'], **{field:value})
    assert run(lab,data).reason is R.GENERATION_MISMATCH


@pytest.mark.parametrize('mode', ('wrong_claim','missing_claim','active_owned','claim_error','baseline_error','reader_error'))
def test_ownership_and_baseline(lab,monkeypatch,mode):
    def error(*args):
        raise PermissionError('Controlled invalid ownership or baseline')
    if mode == 'wrong_claim': monkeypatch.setattr(M,'require_operation_claims',lambda *a:(B,))
    elif mode == 'missing_claim': monkeypatch.setattr(M,'require_operation_claims',lambda *a:())
    elif mode == 'active_owned': monkeypatch.setattr(M,'restricted_operation_components',lambda *a:{B})
    elif mode == 'claim_error': monkeypatch.setattr(M,'require_operation_claims',error)
    elif mode == 'baseline_error': monkeypatch.setattr(M.EventStore,'_validate_acrr_preparation_baseline',staticmethod(error))
    elif mode == 'reader_error':
        def bad(*a): raise RuntimeError('Invalid history')
        monkeypatch.setattr(M.EventStore,'_read_validated_remediation',staticmethod(bad))
    reason = R.BASELINE_REJECTED if mode == 'baseline_error' else R.JOURNAL_INVALID if mode == 'reader_error' else R.OWNERSHIP_REJECTED
    assert run(lab,setup()).reason is reason


@pytest.mark.parametrize('mode', ('digest','no_indicators','tampered','stale','future'))
def test_evidence(lab,mode):
    data=setup()
    if mode=='digest': data['request']=replace(data['request'],event_sha256='b'*64)
    elif mode=='no_indicators': data=setup(indicator=False)
    elif mode=='tampered': data['entries']=((data['entries'][0][0], b'changed'),)
    elif mode=='stale': data['request']=replace(data['request'],observed_at=NOW-timedelta(seconds=300))
    elif mode=='future': data['request']=replace(data['request'],observed_at=NOW+timedelta(seconds=1))
    assert run(lab,data).outcome is O.REJECTED


@pytest.mark.parametrize('mode', ('transaction','query_only','foreign_keys','row_factory'))
def test_snapshot_contract(lab,mode):
    lab.rollback()
    if mode=='query_only': lab.execute('PRAGMA query_only=OFF')
    if mode=='foreign_keys': lab.execute('PRAGMA foreign_keys=OFF')
    if mode=='row_factory': lab.row_factory=None
    if mode!='transaction': lab.execute('BEGIN')
    assert run(lab,setup()).outcome is O.UNAVAILABLE


def test_real_inherited_journal_and_ownership(tmp_path):
    """Actual durable reader and ownership validator, plus cross-layer denial."""
    helpers=runpy.run_path(str(Path(__file__).with_name('test_layer3_acrr_integration.py')))
    path, _, _=helpers['laboratory'](tmp_path)
    con=sqlite3.connect(str(path))
    con.row_factory=sqlite3.Row
    con.execute('PRAGMA foreign_keys=ON')
    assert con.execute('PRAGMA foreign_keys').fetchone()[0]==1
    con.execute('PRAGMA query_only=ON'); con.execute('BEGIN')
    try:
        item, history=M.EventStore._read_validated_remediation(con,'remediation-1')
        assert item.layer_id==3 and item.state is S.PREPARED and len(history)==1
        assert M.require_operation_claims(con,'ACRR',item.remediation_id)==(item.component_id,)
        assert M.restricted_operation_components(con,(item.active_component_id,))==set()
        row=con.execute('SELECT strategy_generation, active_strategy_id, configuration_digest FROM defensive_strategy_revisions WHERE formation=? AND layer_id=?',(item.formation,item.layer_id)).fetchone()
        assert row is not None
        context=M.TrustGenerationContext(item.component_id,item.active_component_id,item.formation,item.layer_id,
                                         item.function,item.component_generation,item.active_component_generation,
                                         row[0],row[1],row[2],item.policy_version)
        M.validate_remediation_generation(item,context)
        M.EventStore._validate_acrr_preparation_baseline(con,item,context)
        result=run(con,setup())
        assert result.reason is R.SCOPE_MISMATCH, result
    finally:
        con.close()


@pytest.mark.parametrize('mode', ('prepared','reconciliation','terminal','nonprepared'))
def test_recorded_lifecycle_classification(lab,monkeypatch,mode):
    if mode=='prepared':
        assert run(lab,setup()).outcome is O.REVIEWABLE_REFERENCE
        return
    state, outcome = {'reconciliation':(S.REQUIRES_RECONCILIATION,O.RECONCILIATION_REQUIRED),
                      'terminal':(S.FAILED,O.TERMINAL_REFERENCE),
                      'nonprepared':(S.QUARANTINED,O.NON_PREPARED_REFERENCE)}[mode]
    item=replace(record(),state=state,updated_at=NOW,
                 completed_at=NOW if state is S.COMPLETED else None,
                 failure_reason='Controlled uncertain outcome' if state in (S.FAILED,S.REQUIRES_RECONCILIATION) else None)
    monkeypatch.setattr(M.EventStore,'_read_validated_remediation',staticmethod(lambda c,i:(item,({},{}))))
    assert run(lab,setup()).outcome is outcome


def test_real_layer7_readers_synthetic_schema():
    """Actual inherited readers with a detached Layer 7 SQLite fixture."""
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
        item=record(); data=setup(); stamp=NOW.isoformat()
        con.executemany('INSERT INTO security_components VALUES (?,?,?,?,?,?,?,?,?,?)',
            [(A,7,'primary',item.function,'standby','fenced',B,0,2,stamp),
             (B,7,'primary',item.function,'active','healthy',None,1,3,stamp)])
        con.execute('INSERT INTO recovery_journal VALUES (?,?,?,?,?,?,?)',('recovery-1','COMPLETED',A,B,'primary',7,'compromised'))
        con.execute('INSERT INTO defensive_strategy_revisions VALUES (?,?,?,?,?)',('primary',7,1,'strategy-1','a'*64))
        fields=asdict(item); fields.update(state=item.state.value,created_at=stamp,updated_at=stamp)
        con.execute('INSERT INTO remediation_journal ('+','.join(fields)+') VALUES ('+','.join('?' for _ in fields)+')',tuple(fields.values()))
        con.execute('INSERT INTO remediation_state_history VALUES (?,?,?,?,?,?,?)',
                    (item.remediation_id,1,None,'PREPARED',item.reason,'synthetic-test',stamp))
        con.execute('INSERT INTO component_operation_claims VALUES (?,?,?,?,?)',(A,'ACRR',None,item.remediation_id,stamp))
        con.commit(); con.execute('PRAGMA query_only=ON'); con.execute('BEGIN')
        result=run(con,data)
        assert result.outcome is O.REVIEWABLE_REFERENCE, result
        assert result.ownership_reference_verified and result.generation_reference_verified
        assert run(con,data)==result
    finally:
        con.close()


@pytest.mark.parametrize('mode', ('unknown','unavailable','no_indicator','tampered'))
def test_threat_fail_closed(lab,mode):
    data=setup(indicator=mode!='no_indicator')
    if mode=='unknown': data.update(entries=None)
    elif mode=='unavailable':
        data.update(entries=None,event_availability=Availability.UNAVAILABLE)
    elif mode=='tampered': data['entries']=((data['entries'][0][0], b'changed'),)
    result=run(lab,data)
    assert result.outcome is {'unknown':O.UNKNOWN,'unavailable':O.UNAVAILABLE,'no_indicator':O.REJECTED,'tampered':O.REJECTED}[mode]
    assert result.reference_fingerprint is None


def test_malformed_ownership_result(lab, monkeypatch):
    monkeypatch.setattr(M, 'require_operation_claims', lambda *args: iter((A,)))
    assert run(lab, setup()).reason is R.OWNERSHIP_REJECTED
