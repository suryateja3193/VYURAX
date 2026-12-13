from dataclasses import replace
from datetime import timedelta
import pytest
from backend.app.core.ai_output_validation import validate_output, analyze_validated
from backend.app.core.ai_provider_lifecycle import ProviderConfiguration, known_descriptors
from backend.app.models.ai_security_models import AdvisoryOutcome, AdvisoryReference, RiskLevel, EvidenceKind, EvidenceState
from backend.app.core.ai_privacy import project_telemetry
from test_ai_telemetry import NOW, norm, row
from test_ai_privacy import KEY


def projection():
    return project_telemetry(norm(row(),row(reference_id='second',kind=EvidenceKind.OWNERSHIP)),KEY)


@pytest.mark.parametrize('enabled,provider,outcome', [(False,0,AdvisoryOutcome.UNAVAILABLE),(True,0,AdvisoryOutcome.REVIEW_REQUIRED),(True,1,AdvisoryOutcome.REVIEW_REQUIRED)])
def test_valid_output(enabled,provider,outcome):
    p=projection(); cfg=ProviderConfiguration(2,enabled,known_descriptors()[provider])
    result=analyze_validated(p,cfg,NOW)
    assert result.advisory.outcome is outcome
    assert result.metadata_sha256==p.telemetry.metadata_sha256 and result.configuration_revision==2
    assert result.advisory.risk is RiskLevel.UNKNOWN and not result.advisory.operational_execution_authorized


@pytest.mark.parametrize('mutation', ['foreign','wrong_request','subset','risk','reverse','no_indicator','empty','dict','string','none','authority'])
def test_bad_output(mutation):
    p=projection(); cfg=ProviderConfiguration(2,True,known_descriptors()[1]); good=analyze_validated(p,cfg,NOW).advisory
    bad={'foreign':lambda:replace(good,evidence_ids=('foreign',)), 'wrong_request':lambda:replace(good,request_id='other'),
         'subset':lambda:replace(good,evidence_ids=good.evidence_ids[:1]), 'risk':lambda:replace(good,risk=RiskLevel.CRITICAL),
         'reverse':lambda:replace(good,evidence_ids=good.evidence_ids[::-1]),
         'no_indicator':lambda:replace(good,outcome=AdvisoryOutcome.NO_INDICATOR_REPORTED),
         'empty':lambda:AdvisoryReference(good.request_id,AdvisoryOutcome.UNKNOWN,RiskLevel.UNKNOWN),
         'dict':lambda:{'risk':'critical'}, 'string':lambda:'review_required', 'none':lambda:None,
         'authority':lambda:good}[mutation]()
    if mutation=='authority':
        object.__setattr__(bad,'operational_execution_authorized',True)
    assert validate_output(p,cfg,NOW,bad).advisory.outcome is AdvisoryOutcome.REJECTED


@pytest.mark.parametrize('state', [EvidenceState.MISSING,EvidenceState.UNTRUSTED,EvidenceState.CONFLICTING,EvidenceState.UNAVAILABLE])
def test_inconclusive_evidence_cannot_support_review(state):
    p=project_telemetry(norm(row(state=state)),KEY); cfg=ProviderConfiguration(2,True,known_descriptors()[0])
    req=p.telemetry.request
    false_review=AdvisoryReference(req.request_id,AdvisoryOutcome.REVIEW_REQUIRED,RiskLevel.UNKNOWN,(req.evidence[0].reference_id,))
    assert validate_output(p,cfg,NOW,false_review).advisory.outcome is AdvisoryOutcome.REJECTED


def test_expired_input():
    with pytest.raises(ValueError):
        analyze_validated(projection(),ProviderConfiguration(2,True,known_descriptors()[0]),NOW+timedelta(seconds=301))
