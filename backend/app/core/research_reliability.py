"""Descriptive statistics for bounded, offline synthetic experiments."""
from statistics import median, stdev, mean
from math import isfinite


def describe(values):
    if type(values) is not tuple or not 2 <= len(values) <= 10000:
        raise ValueError('expected at least two bounded observations')
    if any(type(x) not in (int, float) or not isfinite(x) or x < 0 for x in values):
        raise ValueError('invalid observation')
    ordered = sorted(values)
    avg = mean(ordered)
    sd = stdev(ordered)
    return dict(n=len(ordered), minimum=ordered[0], maximum=ordered[-1],
                median=median(ordered), mean=avg, sample_sd=sd,
                coefficient_of_variation=sd/avg if avg else None)


def percentile95(values):
    describe(values)
    return sorted(values)[(95*len(values)+99)//100-1]


def trial_summary(trials):
    if type(trials) is not tuple or not 2 <= len(trials) <= 100:
        raise ValueError('invalid trial inventory')
    rates, tails = [], []
    correct = 0
    for t in trials:
        if (type(t['correct']) is not int or t['correct'] <= 0 or t['failures'] != 0
                or t['operational_execution_authorized'] is not False
                or type(t['elapsed_ns']) is not int or t['elapsed_ns'] <= 0
                or len(t['attempts']) != t['correct']):
            raise ValueError('invalid accepted trial')
        durations = tuple(a['elapsed_ns'] for a in t['attempts'])
        tails.append(percentile95(durations))
        rates.append(t['correct']*1e9/t['elapsed_ns'])
        correct += t['correct']
    return dict(trials=len(trials), correct=correct, throughput=describe(tuple(rates)),
                trial_p95_ns=describe(tuple(tails)), operational_execution_authorized=False)


def paired_summary(trials):
    overall = trial_summary(trials)
    result = {}
    for key in ('0', '1'):
        hits = eligible = 0
        p95 = []
        for trial in trials:
            times = []
            for a in trial['attempts']:
                r = a['providers'][key]
                if (r['correct'] is not True or r['operational_execution_authorized'] is not False
                        or r['outcome'] != a['expected']):
                    raise ValueError('provider contract mismatch')
                times.append(r['elapsed_ns'])
                if a['expected'] == 'review_required':
                    eligible += 1
                    hits += r['top1_preference_match'] is True
            p95.append(percentile95(tuple(times)))
        result[key] = dict(top1_matches=hits, top1_eligible=eligible,
                           trial_p95_ns=describe(tuple(p95)))
    return dict(overall=overall, providers=result, statistical_independence_established=False)
