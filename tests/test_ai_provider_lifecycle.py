from dataclasses import replace
import pytest
from backend.app.core.ai_provider_lifecycle import (
    ProviderConfiguration, default_configuration, transition_configuration, analyze_configured, MAX_CONFIG_REVISION,
)
from backend.app.core.ai_reference_provider import DeterministicReferenceProvider
from backend.app.core.ai_local_model import LocalStatisticalProvider, local_descriptor
from backend.app.models.ai_security_models import AdvisoryOutcome, EvidenceState, RiskLevel
from test_ai_reference_provider import request_for


def test_disabled_default():
    c = default_configuration()
    r = request_for(EvidenceState.REPORTED)
    assert not c.enabled and analyze_configured(r,c).outcome is AdvisoryOutcome.UNAVAILABLE


@pytest.mark.parametrize('revision',[True,0,-1,MAX_CONFIG_REVISION+1,1.0])
def test_revision(revision):
    with pytest.raises(ValueError):
        replace(default_configuration(),revision=revision)


@pytest.mark.parametrize('enabled',[1,None,'yes'])
def test_enable_type(enabled):
    with pytest.raises(ValueError):
        replace(default_configuration(),enabled=enabled)


@pytest.mark.parametrize('field,value',[('revision','v2'),('provider_id','unknown')])
def test_unpinned_provider(field,value):
    with pytest.raises(ValueError):
        replace(default_configuration(),descriptor=replace(local_descriptor(),**{field:value}))


@pytest.mark.parametrize('revision',[1,3,4])
def test_stale_or_skipped_revision(revision):
    with pytest.raises(ValueError):
        transition_configuration(default_configuration(),replace(default_configuration(),revision=revision))


def test_revision_exhausted():
    old = replace(default_configuration(),revision=MAX_CONFIG_REVISION)
    with pytest.raises(ValueError):
        transition_configuration(old,old)


def test_explicit_lifecycle():
    initial = default_configuration()
    ref = transition_configuration(initial,replace(initial,revision=2,enabled=True))
    r = request_for(*([EvidenceState.REPORTED]*5))
    assert analyze_configured(r,ref) == DeterministicReferenceProvider().analyze(r)
    local = transition_configuration(ref,ProviderConfiguration(3,True,local_descriptor()))
    assert analyze_configured(r,local) == LocalStatisticalProvider().analyze(r)
    assert analyze_configured(r,local).evidence_ids != analyze_configured(r,ref).evidence_ids
    disabled = transition_configuration(local,replace(local,revision=4,enabled=False))
    assert analyze_configured(r,disabled).outcome is AdvisoryOutcome.UNAVAILABLE
    assert not initial.enabled and ref.enabled and local.enabled


def test_forged_config_rejected():
    c = default_configuration()
    object.__setattr__(c,'enabled',1)
    assert analyze_configured(request_for(EvidenceState.REPORTED),c).outcome is AdvisoryOutcome.REJECTED


def test_failure_does_not_fallback(monkeypatch):
    def broken(self,request):
        raise RuntimeError('synthetic failure')
    monkeypatch.setattr(LocalStatisticalProvider,'analyze',broken)
    a = analyze_configured(request_for(EvidenceState.REPORTED),ProviderConfiguration(2,True,local_descriptor()))
    assert a.outcome is AdvisoryOutcome.UNAVAILABLE and a.risk is RiskLevel.UNKNOWN and not a.evidence_ids


def test_invalid_response_rejected(monkeypatch):
    monkeypatch.setattr(LocalStatisticalProvider,'analyze',lambda self,request: {'execute':True})
    a = analyze_configured(request_for(EvidenceState.REPORTED),ProviderConfiguration(2,True,local_descriptor()))
    assert a.outcome is AdvisoryOutcome.REJECTED and not a.operational_execution_authorized
