from dataclasses import replace
from datetime import datetime, timezone
import pytest
from backend.app.core.ai_reference_provider import DeterministicReferenceProvider
from backend.app.core.ai_provider import validate_provider_response, ProviderKind
from backend.app.models.ai_security_models import (
    AdvisoryOutcome, AnalysisRequest, AnalysisTask, EvidenceKind, EvidenceReference, EvidenceState, RiskLevel,
)

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


def request_for(*states, task=AnalysisTask.PRIORITIZATION):
    return AnalysisRequest('request', task, NOW, tuple(EvidenceReference(
        f'ref-{i}', i % 8 + 1, list(EvidenceKind)[i % len(EvidenceKind)], state, NOW, 'a'*64)
        for i, state in enumerate(states)))


@pytest.mark.parametrize('task', list(AnalysisTask))
def test_reference_does_not_infer_risk(task):
    p = DeterministicReferenceProvider()
    r = request_for(EvidenceState.REPORTED, task=task)
    result = p.analyze(r)
    assert result.outcome is AdvisoryOutcome.REVIEW_REQUIRED
    assert result.risk is RiskLevel.UNKNOWN and result.evidence_ids == ('ref-0',)
    assert result.reference_only and result.human_review_required
    assert not result.operational_execution_authorized and not result.source_provenance_authenticated
    assert validate_provider_response(r, p.descriptor(), p.descriptor(), result) == result


@pytest.mark.parametrize('state,outcome', [
    (EvidenceState.MISSING, AdvisoryOutcome.UNKNOWN), (EvidenceState.STALE, AdvisoryOutcome.UNKNOWN),
    (EvidenceState.UNKNOWN, AdvisoryOutcome.UNKNOWN), (EvidenceState.UNAVAILABLE, AdvisoryOutcome.UNAVAILABLE),
    (EvidenceState.CONFLICTING, AdvisoryOutcome.REJECTED), (EvidenceState.UNTRUSTED, AdvisoryOutcome.REJECTED)])
def test_incomplete_reference(state, outcome):
    r = request_for(EvidenceState.REPORTED, state)
    result = DeterministicReferenceProvider().analyze(r)
    assert result.outcome is outcome and not result.evidence_ids and result.risk is RiskLevel.UNKNOWN


def test_conflict_precedes_unavailability():
    assert DeterministicReferenceProvider().analyze(request_for(EvidenceState.UNAVAILABLE, EvidenceState.CONFLICTING)).outcome is AdvisoryOutcome.REJECTED


def test_stable_order_and_identity():
    p = DeterministicReferenceProvider()
    r = request_for(EvidenceState.REPORTED, EvidenceState.REPORTED)
    assert p.analyze(r) == p.analyze(replace(r, evidence=tuple(reversed(r.evidence))))
    assert p.descriptor().kind is ProviderKind.DETERMINISTIC_REFERENCE


def test_forged_request_rejected():
    r = request_for(EvidenceState.REPORTED)
    object.__setattr__(r, 'evidence', ())
    with pytest.raises(ValueError):
        DeterministicReferenceProvider().analyze(r)
