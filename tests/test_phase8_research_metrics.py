import pytest
from backend.app.core.research_metrics import (
    latency_summary_ns, throughput_per_second, classification_metrics, paired_deltas,
)


def test_latency_nearest_rank():
    s = latency_summary_ns(tuple(range(100, 0, -1)))
    assert (s.count,s.minimum_ns,s.median_ns,s.p95_ns,s.p99_ns,s.maximum_ns)==(100,1,50,95,99,100)


@pytest.mark.parametrize('sample', [(), [], (True,), (-1,), (float('nan'),), (float('inf'),), ('1',), (2**63,), (1,)*100001])
def test_invalid_latency(sample):
    with pytest.raises(ValueError):
        latency_summary_ns(sample)


def test_single_latency():
    assert latency_summary_ns((0,)).p99_ns==0


@pytest.mark.parametrize('count,elapsed', [(True,1),(1,False),(-1,1),(1,0),(1,-1),(1,1.0)])
def test_invalid_throughput(count,elapsed):
    with pytest.raises(ValueError):
        throughput_per_second(count,elapsed)


def test_throughput():
    assert throughput_per_second(100, 2_000_000_000)==50
    assert throughput_per_second(0, 1)==0


def test_classification():
    m=classification_metrics(8,2,18,2)
    assert (m.precision,m.recall,m.false_positive_rate,m.accuracy,m.f1)==(.8,.8,.1,26/30,.8)


def test_empty_classification():
    m=classification_metrics(0,0,0,0)
    assert (m.precision,m.recall,m.false_positive_rate,m.accuracy,m.f1)==(None,)*5


@pytest.mark.parametrize('counts', [(True,0,0,0),(0,-1,0,0),(0,0,1.0,0),(0,0,0,2**63)])
def test_invalid_classification(counts):
    with pytest.raises(ValueError):
        classification_metrics(*counts)


def test_pairing():
    assert paired_deltas((2,4),(3,1))==(-1,3)


@pytest.mark.parametrize('a,b', [((1,2),(1,)),((),()),((1,),(-1,))])
def test_pairing_rejects(a,b):
    with pytest.raises(ValueError):
        paired_deltas(a,b)


def test_large_integer_precision():
    assert paired_deltas((2**60+1,), (2**60,))==(1,)
    assert latency_summary_ns((2**60+1,)).maximum_ns==2**60+1
