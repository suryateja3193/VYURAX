import sqlite3
import pytest
from backend.app.core.production_ai_observability import inspect_audit_records
from backend.app.core.ai_audit_records import initialize_audit_ledger,append_analysis_record
from backend.app.core.ai_privacy import project_telemetry
from backend.app.models.ai_security_models import EvidenceState
from test_ai_telemetry import NOW,row,norm
from test_ai_privacy import KEY
from test_ai_prioritization import cfg

@pytest.fixture
def ledger():
    con=sqlite3.connect(':memory:'); con.execute('BEGIN'); initialize_audit_ledger(con)
    try: yield con
    finally: con.close()

@pytest.mark.parametrize('state,expected',[(EvidenceState.REPORTED,'MANUAL_REVIEW'),(EvidenceState.MISSING,'WITHHOLD_UNKNOWN'),(EvidenceState.CONFLICTING,'WITHHOLD_REJECTED'),(EvidenceState.UNAVAILABLE,'WITHHOLD_UNAVAILABLE')])
def test_routing(ledger,state,expected):
    r=append_analysis_record(ledger,project_telemetry(norm(row(state=state)),KEY),cfg(),NOW)
    assert inspect_audit_records(ledger,(r.record_id,))==((r.record_id,expected),)


def test_missing(ledger):
    assert inspect_audit_records(ledger,('0'*64,))==(('0'*64,'MISSING_RECORD'),)


def test_tampered(ledger):
    r=append_analysis_record(ledger,project_telemetry(norm(row()),KEY),cfg(),NOW)
    ledger.execute("UPDATE ai_analysis_records SET payload='{}'")
    with pytest.raises(ValueError): inspect_audit_records(ledger,(r.record_id,))

@pytest.mark.parametrize('ids',[(),('0'*64,'0'*64),('bad',),tuple(f'{i:064x}' for i in range(65))])
def test_invalid(ledger,ids):
    with pytest.raises(ValueError): inspect_audit_records(ledger,ids)
