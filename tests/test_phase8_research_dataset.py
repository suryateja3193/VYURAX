from collections import Counter
import pytest
from backend.app.core.research_dataset import SEEDS, contract_dataset, dataset_digest
from backend.app.models.ai_security_models import AdvisoryOutcome


@pytest.mark.parametrize('seed', SEEDS)
def test_dataset_coverage(seed):
    rows = contract_dataset(seed)
    assert len(rows) == 56
    assert len({f.request.request_id for f in rows}) == 56
    assert Counter(f.request.evidence[0].layer for f in rows) == {i: 7 for i in range(1, 9)}
    assert Counter(f.expected for f in rows) == {AdvisoryOutcome.REVIEW_REQUIRED: 8, AdvisoryOutcome.UNKNOWN: 24,
        AdvisoryOutcome.UNAVAILABLE: 8, AdvisoryOutcome.REJECTED: 16}
    assert rows == contract_dataset(seed)
    assert len(dataset_digest(seed)) == 64


@pytest.mark.parametrize('seed', [True, '8101', 0, -1, 8104, None])
def test_invalid_seed(seed):
    with pytest.raises(ValueError):
        contract_dataset(seed)


def test_distinct_datasets():
    assert len({dataset_digest(s) for s in SEEDS}) == 3
    assert len({f.request.request_id for s in SEEDS for f in contract_dataset(s)}) == 168
