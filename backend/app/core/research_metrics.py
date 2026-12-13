"""Pure bounded research measurements; no operational decision authority."""
from dataclasses import dataclass
from math import isfinite

MAX_SAMPLES = 100000
MAX_COUNT = 2**63 - 1


def _count(value):
    if type(value) is not int or not 0 <= value <= MAX_COUNT:
        raise ValueError('invalid count')
    return value


def _number(value):
    if type(value) not in (int, float) or not 0 <= value <= MAX_COUNT or not isfinite(value):
        raise ValueError('invalid measurement')
    return value


def _samples(values):
    if type(values) is not tuple or not 1 <= len(values) <= MAX_SAMPLES:
        raise ValueError('invalid sample inventory')
    return tuple(_number(v) for v in values)


@dataclass(frozen=True)
class LatencySummary:
    count: int
    minimum_ns: float
    median_ns: float
    p95_ns: float
    p99_ns: float
    maximum_ns: float


def latency_summary_ns(values):
    """Nearest-rank quantiles, including p50; never silently discard samples."""
    x = sorted(_samples(values))
    n = len(x)
    def rank(p):
        return x[(n*p+99)//100-1]
    return LatencySummary(n, x[0], rank(50), rank(95), rank(99), x[-1])


def throughput_per_second(completed, elapsed_ns):
    count = _count(completed)
    elapsed = _count(elapsed_ns)
    if elapsed == 0:
        raise ValueError('zero elapsed time')
    return count * 1_000_000_000 / elapsed


@dataclass(frozen=True)
class ClassificationMetrics:
    true_positive: int
    false_positive: int
    true_negative: int
    false_negative: int
    precision: float | None
    recall: float | None
    false_positive_rate: float | None
    accuracy: float | None
    f1: float | None


def classification_metrics(tp, fp, tn, fn):
    tp, fp, tn, fn = map(_count, (tp, fp, tn, fn))
    def ratio(n, d):
        return n/d if d else None
    return ClassificationMetrics(tp, fp, tn, fn, ratio(tp,tp+fp), ratio(tp,tp+fn),
                                 ratio(fp,fp+tn), ratio(tp+tn,tp+fp+tn+fn),
                                 ratio(2*tp,2*tp+fp+fn))


def paired_deltas(candidate, baseline):
    """Caller must independently establish pairing, matching units and workload."""
    a, b = _samples(candidate), _samples(baseline)
    if len(a) != len(b):
        raise ValueError('unpaired inventories')
    return tuple(x-y for x,y in zip(a,b))
