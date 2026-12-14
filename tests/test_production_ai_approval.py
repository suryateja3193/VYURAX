from dataclasses import replace
from datetime import timedelta
import pytest
from backend.app.core.production_ai_approval import advisory_review_digest, review_ai_advisory
from backend.app.core.production_authorization_reference import ReferenceApproval
from backend.app.core.ai_output_validation import analyze_validated
from backend.app.core.ai_privacy import project_telemetry
from backend.app.models.ai_security_models import RiskLevel
from test_ai_telemetry import NOW,row,norm
from test_ai_privacy import KEY
from test_ai_prioritization import cfg


def case():
    p=project_telemetry(norm(row()),KEY); c=cfg(); a=analyze_validated(p,c,NOW).advisory
    d=advisory_review_digest(p,c,NOW,a); t=int(NOW.timestamp())
    assert d is not None
    approvals=tuple(ReferenceApproval(i,d,t,t+100) for i in ('a','b'))
    return p,c,a,approvals,t


def test_valid_review_only():
    p,c,a,approvals,t=case()
    assert review_ai_advisory(p,c,NOW,a,approvals,frozenset(('a','b')),t,False)=='REFERENCE_REVIEW_COMPLETE_NO_EXECUTION_AUTHORITY'

@pytest.mark.parametrize('fault',['stop','unknown_stop','foreign','risk','missing','duplicate','expired','future','changed_revision'])
def test_withheld(fault):
    p,c,a,approvals,t=case(); stop=False; at=NOW
    if fault=='stop': stop=True
    elif fault=='unknown_stop': stop=None
    elif fault=='foreign': a=replace(a,request_id='foreign')
    elif fault=='risk': a=replace(a,risk=RiskLevel.CRITICAL)
    elif fault=='missing': approvals=approvals[:1]
    elif fault=='duplicate': approvals=(approvals[0],approvals[0])
    elif fault=='expired': t+=100
    elif fault=='future': at=NOW+timedelta(seconds=1)
    elif fault=='changed_revision': c=replace(c,revision=c.revision+1)
    assert review_ai_advisory(p,c,at,a,approvals,frozenset(('a','b')),t,stop).startswith('WITHHELD_')
