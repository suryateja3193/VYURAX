import pytest
from backend.app.core.research_reliability import describe, percentile95, trial_summary, paired_summary


def trial():
    return dict(correct=2, failures=0, elapsed_ns=200, operational_execution_authorized=False,
                attempts=[dict(elapsed_ns=10), dict(elapsed_ns=20)])


def test_description():
    d = describe((1, 2, 3))
    assert d['median'] == 2 and d['sample_sd'] == 1 and d['coefficient_of_variation'] == 0.5


def test_zero_variation():
    assert describe((0, 0))['coefficient_of_variation'] is None


@pytest.mark.parametrize('values', [(1,), (True, 2), (float('inf'), 2), (-1, 2)])
def test_invalid_observations(values):
    with pytest.raises(ValueError):
        describe(values)


def test_percentile_and_trial():
    assert percentile95(tuple(range(1, 101))) == 95
    result = trial_summary((trial(), trial()))
    assert result['correct'] == 4 and result['trial_p95_ns']['median'] == 20


def test_invalid_trial():
    t = trial()
    t['failures'] = 1
    with pytest.raises(ValueError):
        trial_summary((t, trial()))


def test_paired():
    t = trial()
    for a in t['attempts']:
        a['expected'] = 'review_required'
        a['providers'] = {key: dict(correct=True, operational_execution_authorized=False,
                                  outcome='review_required', elapsed_ns=5,
                                  top1_preference_match=key == '1') for key in ('0', '1')}
    r = paired_summary((t, t))
    assert r['providers']['0']['top1_matches'] == 0
    assert r['providers']['1']['top1_matches'] == 4
    assert r['statistical_independence_established'] is False
