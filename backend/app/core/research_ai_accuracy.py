"""Synthetic review-required classification and ranking, not detection accuracy."""
from dataclasses import asdict
from backend.app.core.research_metrics import classification_metrics, latency_summary_ns
from backend.app.core.research_ai_comparison import paired_trial
from backend.app.models.ai_security_models import AdvisoryOutcome


def provider_metrics(attempts, index):
    if type(attempts) is not list or not attempts or index not in ('0', '1'):
        raise ValueError('invalid paired observations')
    tp = fp = tn = fn = hits = eligible = 0
    durations = []
    for a in attempts:
        truth = AdvisoryOutcome(a['expected']) is AdvisoryOutcome.REVIEW_REQUIRED
        row = a['providers'][index]
        prediction = AdvisoryOutcome(row['outcome']) is AdvisoryOutcome.REVIEW_REQUIRED
        tp += truth and prediction
        fp += not truth and prediction
        tn += not truth and not prediction
        fn += truth and not prediction
        if truth:
            eligible += 1
            hits += row['top1_preference_match'] is True
        durations.append(row['elapsed_ns'])
    return dict(classification=asdict(classification_metrics(tp,fp,tn,fn)),
                top1_matches=hits, top1_eligible=eligible,
                latency=asdict(latency_summary_ns(tuple(durations))))


def accuracy_trial(seed, passes):
    trial = paired_trial(seed,passes)
    trial['metrics'] = {index:provider_metrics(trial['attempts'],index) for index in ('0','1')}
    return trial
