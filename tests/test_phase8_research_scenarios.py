from dataclasses import replace
import pytest
from backend.app.core.research_scenarios import baseline_plan, validate_trial


def test_schedule():
    p = baseline_plan()
    assert len(p) == 15 and len({(x.seed,x.repeat) for x in p}) == 15
    assert all(validate_trial(x) == x for x in p)
    assert len({x.seed for x in p[:3]}) == 3
    assert p[0].seed != p[3].seed


@pytest.mark.parametrize('changes', [{'seed':0},{'repeat':5},{'repeat':True},{'dataset_sha256':'0'*64},
    {'warmup_passes':0},{'measured_passes':4},{'warmup_passes':True},{'measured_passes':True}])
def test_invalid_plan(changes):
    with pytest.raises(ValueError):
        validate_trial(replace(baseline_plan()[0], **changes))


def test_wrong_type():
    with pytest.raises(ValueError):
        validate_trial(None)
