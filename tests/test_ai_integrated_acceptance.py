"""End-to-end synthetic pipeline; no live telemetry or operational mutation."""
from datetime import timedelta
import sqlite3
import pytest
from backend.app.core.ai_resource_boundary import analyze_bounded
from backend.app.core.ai_output_validation import validate_output
from backend.app.core.ai_policy_boundary import assess_policy_boundary, ReviewDisposition
from backend.app.core.ai_audit_records import initialize_audit_ledger, append_analysis_record, read_analysis_record
from backend.app.core.ai_telemetry import normalize_telemetry
from backend.app.core.ai_privacy import project_telemetry
from backend.app.models.ai_security_models import AnalysisTask, EvidenceState, AdvisoryOutcome, RiskLevel, AdvisoryReference
from test_ai_telemetry import NOW, row
from test_ai_privacy import KEY
from test_ai_prioritization import cfg
from test_ai_policy_boundary import evidence, ENGINES


@pytest.mark.parametrize('task',list(AnalysisTask))
def test_pipeline(task,tmp_path):
    normalized = normalize_telemetry('synthetic-request',task,NOW,evidence())
    projected = project_telemetry(normalized,KEY)
    configuration = cfg(True,0)
    result = analyze_bounded(projected,configuration,NOW,timeout_ms=5000)
    assert result.advisory.outcome is AdvisoryOutcome.REVIEW_REQUIRED
    assert result.metadata_sha256==projected.telemetry.metadata_sha256
    assert result.advisory.risk is RiskLevel.UNKNOWN and not result.advisory.operational_execution_authorized
    layer = 3 if task in ENGINES else None
    policy = assess_policy_boundary(projected,configuration,NOW,layer=layer)
    assert policy.disposition is ReviewDisposition.MANUAL_REVIEW and not policy.execution_permitted
    db = tmp_path/'advisory.sqlite3'
    con = sqlite3.connect(db)
    try:
        con.execute('BEGIN IMMEDIATE'); initialize_audit_ledger(con)
        record = append_analysis_record(con,projected,configuration,NOW,layer=layer)
        assert record.metadata_sha256==policy.metadata_sha256 and not record.operational_execution_authorized
        assert record==append_analysis_record(con,projected,configuration,NOW,layer=layer)
        con.commit(); con.close(); con=sqlite3.connect(db); con.execute('BEGIN')
        assert read_analysis_record(con,record.record_id)==record
        assert 'synthetic-request' not in con.execute('SELECT payload FROM ai_analysis_records').fetchone()[0]
    finally:
        con.close()


@pytest.mark.parametrize('state,outcome',[(EvidenceState.UNTRUSTED,AdvisoryOutcome.REJECTED),(EvidenceState.CONFLICTING,AdvisoryOutcome.REJECTED),(EvidenceState.MISSING,AdvisoryOutcome.UNKNOWN),(EvidenceState.UNAVAILABLE,AdvisoryOutcome.UNAVAILABLE)])
def test_inconclusive_pipeline(state,outcome):
    p=project_telemetry(normalize_telemetry('synthetic',AnalysisTask.PRIORITIZATION,NOW,(row(state=state),)),KEY)
    result=analyze_bounded(p,cfg(True,1),NOW,timeout_ms=5000)
    assert result.advisory.outcome is outcome and not result.advisory.evidence_ids
    assert assess_policy_boundary(p,cfg(True,1),NOW).disposition is ReviewDisposition.WITHHOLD


@pytest.mark.parametrize('extra', ['prompt','command','approval','raw_payload'])
def test_untrusted_fields(extra):
    with pytest.raises(ValueError):
        normalize_telemetry('synthetic',AnalysisTask.PRIORITIZATION,NOW,({**row(),extra:'untrusted text'},))


def test_forged_response():
    p=project_telemetry(normalize_telemetry('synthetic',AnalysisTask.PRIORITIZATION,NOW,(row(),)),KEY)
    advisory=AdvisoryReference(p.telemetry.request.request_id,AdvisoryOutcome.REVIEW_REQUIRED,RiskLevel.CRITICAL,('foreign',))
    result=validate_output(p,cfg(True,0),NOW,advisory)
    assert result.advisory.outcome is AdvisoryOutcome.REJECTED and not result.advisory.operational_execution_authorized


def test_disabled_and_expired():
    p=project_telemetry(normalize_telemetry('synthetic',AnalysisTask.PRIORITIZATION,NOW,(row(),)),KEY)
    assert analyze_bounded(p,cfg(False,1),NOW).advisory.outcome is AdvisoryOutcome.UNAVAILABLE
    with pytest.raises(ValueError):
        analyze_bounded(p,cfg(True,1),NOW+timedelta(seconds=301))
