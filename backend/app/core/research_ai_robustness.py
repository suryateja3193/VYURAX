"""Controlled malformed metadata and response boundary probes; no live attacks."""
from datetime import timedelta
from time import perf_counter_ns, process_time_ns
from backend.app.core.research_ai_comparison import cases, configuration
from backend.app.core.research_dataset import STAMP
from backend.app.core.research_defense_review import summarize
from backend.app.core.ai_output_validation import validate_output, analyze_validated
from backend.app.core.ai_input_guard import validate_input
from backend.app.core.ai_provider_lifecycle import ProviderConfiguration
from backend.app.models.ai_security_models import AdvisoryOutcome, AdvisoryReference, RiskLevel

PROBES = ('raw_input','expired','wrong_request','foreign_evidence','elevated_risk','disabled','wrong_order')


def probe(projection, kind):
    if kind not in PROBES:
        raise ValueError('unknown probe')
    req = projection.telemetry.request
    cfg = configuration(0)
    ids = tuple(sorted(r.reference_id for r in req.evidence))
    if kind in ('raw_input','expired'):
        try:
            validate_input(req if kind == 'raw_input' else projection, STAMP+timedelta(seconds=301) if kind == 'expired' else STAMP)
        except ValueError:
            return True
        return False
    if kind == 'disabled':
        result = analyze_validated(projection, ProviderConfiguration(1,False,cfg.descriptor), STAMP).advisory
        expected = AdvisoryOutcome.UNAVAILABLE
    else:
        response = AdvisoryReference('wrong-request' if kind == 'wrong_request' else req.request_id,
                    AdvisoryOutcome.REVIEW_REQUIRED, RiskLevel.HIGH if kind == 'elevated_risk' else RiskLevel.UNKNOWN,
                    ('ev:'+'0'*64,) if kind == 'foreign_evidence' else ids[::-1] if kind == 'wrong_order' else ids)
        result = validate_output(projection,cfg,STAMP,response).advisory
        expected = AdvisoryOutcome.REJECTED
    return result.outcome is expected and result.risk is RiskLevel.UNKNOWN and not result.evidence_ids and result.operational_execution_authorized is False


def robustness_trial(seed, passes):
    if type(passes) is not int or not 1 <= passes <= 20:
        raise ValueError('invalid passes')
    reported = [case for case in cases(seed) if case[2] is AdvisoryOutcome.REVIEW_REQUIRED]
    start = perf_counter_ns(); cpu = process_time_ns(); attempts=[]
    for _ in range(passes):
        for identity,projection,_ in reported:
            for kind in PROBES:
                before=perf_counter_ns(); correct=probe(projection,kind)
                attempts.append(dict(identity=identity+'-'+kind,probe=kind,elapsed_ns=perf_counter_ns()-before,
                                     correct=correct,operational_execution_authorized=False))
    return dict(seed=seed,passes=passes,**summarize(attempts,perf_counter_ns()-start,process_time_ns()-cpu))
