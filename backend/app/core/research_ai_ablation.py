"""Offline component-cost comparison; no runtime controls are disabled."""
from time import perf_counter_ns, process_time_ns
from dataclasses import asdict
from backend.app.core.research_ai_comparison import cases, configuration, checked_result
from backend.app.core.research_defense_review import summarize
from backend.app.core.research_metrics import latency_summary_ns
from backend.app.core.research_dataset import STAMP
from backend.app.core.ai_local_model import LocalStatisticalProvider
from backend.app.core.ai_provider_lifecycle import analyze_configured
from backend.app.core.ai_output_validation import analyze_validated

MODES = ('direct','configured','validated')


def ablation_attempt(case, mode):
    identity, projection, expected = case
    cfg = configuration(1)
    req = projection.telemetry.request
    start=perf_counter_ns()
    if mode == 'direct':
        result=LocalStatisticalProvider().analyze(req)
    elif mode == 'configured':
        result=analyze_configured(req,cfg)
    elif mode == 'validated':
        result=analyze_validated(projection,cfg,STAMP).advisory
    else:
        raise ValueError('unknown ablation mode')
    elapsed=perf_counter_ns()-start
    return dict(identity=identity+'-'+mode,mode=mode,elapsed_ns=elapsed,**checked_result(projection,expected,1,result))


def ablation_trial(seed, passes):
    if type(passes) is not int or not 1 <= passes <= 20:
        raise ValueError('invalid passes')
    fixtures=cases(seed)
    start=perf_counter_ns(); cpu=process_time_ns()
    attempts=[ablation_attempt(case,MODES[(j+i+p)%3]) for p in range(passes) for i,case in enumerate(fixtures) for j in range(3)]
    result=summarize(attempts,perf_counter_ns()-start,process_time_ns()-cpu)
    result['mode_latency']={mode:asdict(latency_summary_ns(tuple(a['elapsed_ns'] for a in attempts if a['mode']==mode))) for mode in MODES}
    return dict(seed=seed,passes=passes,**result)
