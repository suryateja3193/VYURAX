from dataclasses import replace, FrozenInstanceError
from datetime import timedelta
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import runpy
import pytest
from backend.app.models.layer4_endpoint_models import AssetKey, FileIntegrityReference
from backend.app.core.layer4_endpoint_telemetry import TelemetryAvailability as A
from backend.app.core.layer4_file_integrity import (
    FileObservation, FileComparison, IntegrityOutcome as O, IntegrityReason as R,
    IntegrityState as S, assess_file_integrity_references, MAX_BASELINES,
)

H = runpy.run_path(str(Path(__file__).with_name('test_layer4_endpoint_telemetry.py')))
NOW = H['NOW']


def fixture():
    upstream = H['run']()
    obs = upstream.observations[0]
    file = FileIntegrityReference(obs.asset, obs.asset_revision, 'object-1', 1, 'b'*64, obs.observed_at)
    baseline = replace(file, observed_at=NOW-timedelta(days=1))
    return FileObservation(file, obs), baseline, upstream


def assess(entries, baselines, upstream, **changes):
    return assess_file_integrity_references(**(dict(entries=entries, baselines=baselines,
        telemetry=upstream, inventory=H['snapshot'](), evaluated_at=NOW) | changes))


@pytest.mark.parametrize('revision', [1, 2, 3])
@pytest.mark.parametrize('digest', ['b'*64, 'c'*64])
@pytest.mark.parametrize('age', [0, 299, 300, 86400])
def test_comparison(revision, digest, age):
    entry, base, up = fixture()
    base = replace(base, configuration_revision=revision, reported_sha256=digest,
                   observed_at=NOW-timedelta(seconds=age))
    result = assess((entry,), (base,), up)
    expected = S.CONFIGURATION_REVISION_MISMATCH if revision != 1 else S.MATCH_REPORTED if digest == 'b'*64 else S.DIGEST_MISMATCH
    assert result.outcome is O.REFERENCE_COMPARED
    assert result.comparisons[0].state is expected
    assert result.comparisons[0].entry is not entry
    assert result.comparisons[0].baseline is not base
    assert result.human_review_required and result.reference_only
    for name in ('live_file_collection_verified','baseline_provenance_authenticated',
                 'file_evidence_binding_authenticated','filesystem_mutation_authorized',
                 'malicious_modification_confirmed','operational_execution_authorized'):
        assert getattr(result,name) is False


@pytest.mark.parametrize('kind', ['none','issuer','asset','revision','object'])
def test_unknown_baseline(kind):
    entry, base, up = fixture()
    changes = {'issuer':dict(asset=AssetKey('other','asset-1')),
               'asset':dict(asset=AssetKey('issuer-1','other')),
               'revision':dict(asset_revision=2),'object':dict(object_reference='other')}
    bases = () if kind == 'none' else (replace(base, **changes[kind]),)
    assert assess((entry,), bases, up).comparisons[0].state is S.BASELINE_UNKNOWN


@pytest.mark.parametrize('kind', ['duplicate','conflict','future','invalid','overflow','binding','time','revision','boundary'])
def test_rejections(kind):
    entry, base, up = fixture()
    entries, bases, changes = (entry,), (base,), {}
    reason = R.INVALID_REFERENCE
    if kind == 'duplicate':
        bases = (base,base); reason = R.BASELINE_CONFLICT
    elif kind == 'conflict':
        bases = (base,replace(base,reported_sha256='c'*64)); reason = R.BASELINE_CONFLICT
    elif kind == 'future':
        bases = (replace(base,observed_at=NOW+timedelta(seconds=1)),); reason = R.BASELINE_TIME_CONFLICT
    elif kind == 'invalid':
        bases = (None,)
    elif kind == 'overflow':
        bases = (base,)*(MAX_BASELINES+1)
    elif kind == 'binding':
        entries = (); reason = R.OBSERVATION_BINDING_MISMATCH
    elif kind == 'time':
        changes = dict(evaluated_at=NOW+timedelta(seconds=1)); reason = R.CONTEXT_MISMATCH
    elif kind == 'revision':
        up = replace(up,inventory_revision=2); reason = R.CONTEXT_MISMATCH
    elif kind == 'boundary':
        object.__setattr__(base,'operational_execution_authorized',True)
    result = assess(entries,bases,up,**changes)
    assert (result.outcome,result.reason,result.comparisons) == (O.REJECTED,reason,())


@pytest.mark.parametrize('availability,expected', [(A.AVAILABLE,O.UNKNOWN),(A.UNKNOWN,O.UNKNOWN),(A.UNAVAILABLE,O.UNAVAILABLE)])
def test_empty(availability,expected):
    assert assess((),(),H['run']((),availability=availability)).outcome is expected


@pytest.mark.parametrize('field,value', [('asset',AssetKey('a','b')),('asset_revision',2),('observed_at',NOW-timedelta(seconds=1))])
def test_association(field,value):
    entry,_,_ = fixture()
    with pytest.raises(ValueError):
        FileObservation(replace(entry.file,**{field:value}),entry.observation)


@pytest.mark.parametrize('field,value',[('reported_sha256','c'*64),('configuration_revision',2)])
def test_conflicting_claims(field,value):
    entry,base,_ = fixture()
    up = H['run']((H['raw'](),H['raw'](event_id='event-2')))
    second = FileObservation(replace(entry.file,**{field:value}),up.observations[1])
    result = assess((entry,second),(base,),up)
    assert result.reason is R.OBSERVATION_CONFLICT and result.comparisons == ()


def test_immutable_concurrent():
    entry,base,up = fixture()
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda _: assess((entry,),(base,),up),range(16)))
    assert all(r == results[0] for r in results)
    with pytest.raises(FrozenInstanceError):
        results[0].comparisons[0].state = S.BASELINE_UNKNOWN
    with pytest.raises(ValueError):
        FileComparison(entry,base,S.DIGEST_MISMATCH)


def test_stale_revalidation():
    entry,base,up = fixture()
    inventory = H['snapshot'](at=NOW-timedelta(seconds=300))
    result = assess((entry,),(base,),up,inventory=inventory)
    assert result.reason is R.TELEMETRY_REVALIDATION_FAILED
