"""Stage timing summaries; no detection, network or response execution claims."""
from dataclasses import asdict
from backend.app.core.research_metrics import latency_summary_ns
from backend.app.core.research_pipeline import STAGES


def stage_summary(trial):
    if trial['mode'] != 'pipeline' or trial['failures'] or not trial['attempts']:
        raise ValueError('incomplete pipeline trial')
    rows = trial['attempts']
    for a in rows:
        v=a['stage_ns']
        if (type(v) not in (list,tuple) or len(v)!=len(STAGES) or any(type(x) is not int or x<0 for x in v)
                or sum(v)!=a['elapsed_ns'] or a['correct'] is not True):
            raise ValueError('invalid stage timing')
    return {stage:asdict(latency_summary_ns(tuple(a['stage_ns'][i] for a in rows))) for i,stage in enumerate(STAGES)}
