from datetime import timedelta
import pytest
from backend.app.core import ai_resource_boundary as boundary
from backend.app.models.ai_security_models import AnalysisTask, AdvisoryOutcome, EvidenceState, RiskLevel
from test_ai_threat_context import project
from test_ai_telemetry import NOW, row
from test_ai_prioritization import cfg


@pytest.mark.parametrize('provider', [0, 1])
def test_real_worker(provider):
    result = boundary.analyze_bounded(project(AnalysisTask.PRIORITIZATION,row()), cfg(True,provider), NOW, timeout_ms=5000)
    assert result.advisory.outcome is AdvisoryOutcome.REVIEW_REQUIRED
    assert result.advisory.risk is RiskLevel.UNKNOWN and not result.advisory.operational_execution_authorized


@pytest.mark.parametrize('budget', [0, -1, 5001, True, 1.5, '100'])
def test_budget(budget):
    with pytest.raises(ValueError):
        boundary.analyze_bounded(project(AnalysisTask.PRIORITIZATION,row()), cfg(), NOW, timeout_ms=budget)


def test_disabled():
    assert boundary.analyze_bounded(project(AnalysisTask.PRIORITIZATION,row()),cfg(False),NOW).advisory.outcome is AdvisoryOutcome.UNAVAILABLE


def test_busy():
    assert boundary._SLOT.acquire(blocking=False)
    try:
        assert boundary.analyze_bounded(project(AnalysisTask.PRIORITIZATION,row()),cfg(),NOW).advisory.outcome is AdvisoryOutcome.UNAVAILABLE
    finally:
        boundary._SLOT.release()


def test_timeout_and_reuse():
    p = project(AnalysisTask.PRIORITIZATION,row())
    assert boundary.analyze_bounded(p,cfg(),NOW,timeout_ms=1).advisory.outcome is AdvisoryOutcome.UNAVAILABLE
    assert boundary.analyze_bounded(p,cfg(),NOW,timeout_ms=5000).advisory.outcome is AdvisoryOutcome.REVIEW_REQUIRED


def test_expired():
    with pytest.raises(ValueError):
        boundary.analyze_bounded(project(AnalysisTask.PRIORITIZATION,row()),cfg(),NOW+timedelta(seconds=301))


def crash_worker(pipe, projection, config, evaluated_at):
    pipe.close()


def test_failure(monkeypatch):
    monkeypatch.setattr(boundary,'_worker',crash_worker)
    assert boundary.analyze_bounded(project(AnalysisTask.PRIORITIZATION,row()),cfg(),NOW,timeout_ms=5000).advisory.outcome is AdvisoryOutcome.UNAVAILABLE


def oversize_worker(pipe, projection, config, evaluated_at):
    pipe.send_bytes(b'x'*20000)
    pipe.close()


def test_oversize(monkeypatch):
    monkeypatch.setattr(boundary,'_worker',oversize_worker)
    assert boundary.analyze_bounded(project(AnalysisTask.PRIORITIZATION,row()),cfg(),NOW,timeout_ms=5000).advisory.outcome is AdvisoryOutcome.UNAVAILABLE
