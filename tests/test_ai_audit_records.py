from datetime import timedelta
import sqlite3
import pytest
from backend.app.core.ai_audit_records import initialize_audit_ledger, append_analysis_record, read_analysis_record
from backend.app.core.ai_policy_boundary import ReviewDisposition
from backend.app.models.ai_security_models import AnalysisTask, AdvisoryOutcome, EvidenceState
from test_ai_telemetry import NOW,row
from test_ai_threat_context import project
from test_ai_prioritization import cfg
from test_ai_policy_boundary import evidence, ENGINES


@pytest.fixture
def ledger(tmp_path):
    con = sqlite3.connect(tmp_path/'ledger.sqlite3')
    con.execute('BEGIN IMMEDIATE')
    initialize_audit_ledger(con)
    try:
        yield con
    finally:
        con.close()


@pytest.mark.parametrize('task',list(AnalysisTask))
def test_durable_reference(ledger,task):
    p = project(task,*evidence())
    layer = 3 if task in ENGINES else None
    r = append_analysis_record(ledger,p,cfg(True,0),NOW,layer=layer)
    assert r.disposition is ReviewDisposition.MANUAL_REVIEW and r.review_evidence_count == 5
    assert read_analysis_record(ledger,r.record_id) == r
    assert append_analysis_record(ledger,p,cfg(True,0),NOW,layer=layer) == r
    assert ledger.execute('SELECT count(*) FROM ai_analysis_records').fetchone() == (1,)
    payload = ledger.execute('SELECT payload FROM ai_analysis_records').fetchone()[0]
    assert 'policy-0' not in payload and 'ev:' not in payload and 'req:' not in payload
    assert r.reference_only and not r.human_approval_verified and not r.operational_execution_authorized
    assert ledger.in_transaction
    path = ledger.execute('PRAGMA database_list').fetchone()[2]
    ledger.commit()
    reopened = sqlite3.connect(path)
    try:
        reopened.execute('BEGIN')
        assert read_analysis_record(reopened,r.record_id) == r
    finally:
        reopened.close()


def test_rollback(ledger):
    ledger.commit(); ledger.execute('BEGIN IMMEDIATE')
    p = project(AnalysisTask.PRIORITIZATION,row())
    r = append_analysis_record(ledger,p,cfg(True,0),NOW)
    ledger.rollback(); ledger.execute('BEGIN')
    assert read_analysis_record(ledger,r.record_id) is None


def test_conflicting_replay(ledger):
    p = project(AnalysisTask.PRIORITIZATION,row())
    r = append_analysis_record(ledger,p,cfg(True,0),NOW)
    with pytest.raises(ValueError,match='Conflicting'):
        append_analysis_record(ledger,p,cfg(False,0),NOW)
    assert read_analysis_record(ledger,r.record_id) == r


def test_changed_evaluation_time(ledger):
    p = project(AnalysisTask.PRIORITIZATION,row())
    append_analysis_record(ledger,p,cfg(True,0),NOW)
    with pytest.raises(ValueError,match='Conflicting'):
        append_analysis_record(ledger,p,cfg(True,0),NOW+timedelta(seconds=1))


@pytest.mark.parametrize('state,outcome',[(EvidenceState.MISSING,AdvisoryOutcome.UNKNOWN),(EvidenceState.CONFLICTING,AdvisoryOutcome.REJECTED),(EvidenceState.UNAVAILABLE,AdvisoryOutcome.UNAVAILABLE)])
def test_inconclusive(ledger,state,outcome):
    r = append_analysis_record(ledger,project(AnalysisTask.PRIORITIZATION,row(state=state)),cfg(True,0),NOW)
    assert r.outcome is outcome and r.disposition is ReviewDisposition.WITHHOLD and not r.review_evidence_count


def test_disabled(ledger):
    r = append_analysis_record(ledger,project(AnalysisTask.PRIORITIZATION,row()),cfg(False,0),NOW)
    assert r.outcome is AdvisoryOutcome.UNAVAILABLE and not r.provider_enabled


@pytest.mark.parametrize('tamper',["payload='{}'", "payload_sha256='bad'", "payload=printf('%03000d',1)"])
def test_tamper(ledger,tamper):
    r = append_analysis_record(ledger,project(AnalysisTask.PRIORITIZATION,row()),cfg(True,0),NOW)
    ledger.execute('UPDATE ai_analysis_records SET '+tamper)
    with pytest.raises(ValueError):
        read_analysis_record(ledger,r.record_id)


def test_wrong_schema():
    con = sqlite3.connect(':memory:')
    try:
        con.execute('BEGIN'); con.execute('CREATE TABLE components (id TEXT)')
        with pytest.raises(ValueError):
            initialize_audit_ledger(con)
        assert con.execute('SELECT count(*) FROM components').fetchone() == (0,)
    finally:
        con.close()


def test_no_transaction():
    con = sqlite3.connect(':memory:')
    try:
        with pytest.raises(ValueError):
            initialize_audit_ledger(con)
    finally:
        con.close()


def test_unexpected_schema(ledger):
    ledger.execute('CREATE TABLE foreign_table (id TEXT)')
    with pytest.raises(ValueError):
        read_analysis_record(ledger,'0'*64)


def test_no_attach(ledger):
    ledger.execute("ATTACH DATABASE ':memory:' AS extra")
    with pytest.raises(ValueError):
        read_analysis_record(ledger,'0'*64)


def test_no_temp_schema(ledger):
    ledger.execute('CREATE TEMP TABLE ai_analysis_records (id TEXT)')
    with pytest.raises(ValueError):
        read_analysis_record(ledger,'0'*64)


def test_expired_input(ledger):
    with pytest.raises(ValueError):
        append_analysis_record(ledger,project(AnalysisTask.PRIORITIZATION,row()),cfg(True,0),NOW+timedelta(seconds=301))
    assert ledger.execute('SELECT count(*) FROM ai_analysis_records').fetchone() == (0,)
