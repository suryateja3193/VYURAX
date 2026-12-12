"""Regression for reported encryption, key lifecycle and integrity references."""
from dataclasses import replace, fields
from datetime import datetime, timedelta, timezone

import pytest

from backend.app.models import layer6_data_models as m
from backend.app.core.layer6_data_inventory import DataInventory
from backend.app.core.layer6_data_protection import (
    ProtectionBaseline, DataProtectionAssessment, ProtectionOutcome as O,
    ProtectionFinding as F, assess_data_protection_reference,
)

T = datetime(2026, 1, 1, tzinfo=timezone.utc)
OLD = T - timedelta(days=1)


def setup():
    asset = m.DataAssetScope(m.DataAssetKey('issuer-a', 'asset-a'), 1)
    scope = m.DataCopyScope(asset, 'copy-a', 1)
    storage = m.StorageReference(scope, 'store-a', 1, m.DataState.AT_REST, T)
    key = m.KeyReference(scope, 'key-issuer', 'key-a', 1, m.KeyLifecycle.ACTIVE, T)
    integrity = m.IntegrityReference(scope, 'manifest-a', 1, 'a'*64, T)
    policy = m.PolicyReference(asset, 'policy-a', 1, 'class-a', 1, OLD)
    baseline = ProtectionBaseline(policy, scope, 'baseline-a', 1, 1, 'profile-a',
        'key-issuer', 'key-a', 1, replace(integrity, observed_at=OLD), OLD)
    inventory = DataInventory(1, T, (m.DataAssetReference(asset, m.DataLifecycle.ACTIVE, T),),
        (m.ClassificationReference(asset, 'class-a', 1, m.DataClassification.CONFIDENTIAL, T),), (storage,))
    protection = m.ProtectionReference(storage, m.ReportedState.PRESENT_REPORTED, 'profile-a', key, T)
    return dict(protection=protection, integrity=integrity, baseline=baseline, inventory=inventory,
        expected_inventory_revision=1, expected_baseline_revision=1, evaluated_at=T)


def assess(d=None, **changes):
    return assess_data_protection_reference(**((setup() if d is None else d) | changes))


def check(r, outcome, *findings):
    assert r.outcome is outcome and r.findings == findings
    for field in fields(m.ReferenceBoundary):
        assert getattr(r, field.name) is field.default
    assert (r.inventory_revision, r.baseline_revision) == ((1, 1) if outcome in (O.MATCH_REPORTED, O.INDICATORS_PRESENT) else (None, None))


def test_match():
    check(assess(), O.MATCH_REPORTED, F.REFERENCES_MATCH)


@pytest.mark.parametrize('state', [m.DataState.AT_REST, m.DataState.IN_TRANSIT, m.DataState.IN_USE])
def test_storage_state(state):
    d = setup(); p = d['protection']; s = replace(p.storage, state=state)
    check(assess(d, protection=replace(p, storage=s), inventory=replace(d['inventory'], storage=(s,))), O.MATCH_REPORTED, F.REFERENCES_MATCH)


@pytest.mark.parametrize('name', ['protection', 'integrity', 'inventory'])
def test_missing(name):
    check(assess(**{name:None}), O.UNKNOWN, F.MISSING_REFERENCE)


def test_missing_baseline():
    check(assess(baseline=None), O.UNKNOWN, F.MISSING_BASELINE)


def test_unavailable():
    check(assess(available=False), O.UNAVAILABLE, F.SOURCE_UNAVAILABLE)


@pytest.mark.parametrize('name,value', [('available',1), ('expected_inventory_revision',True),
    ('expected_baseline_revision',0), ('expected_baseline_revision',2**63), ('protection',{}),
    ('integrity',{}), ('baseline',{}), ('inventory',{})])
def test_invalid(name,value):
    check(assess(**{name:value}), O.REJECTED, F.INVALID_REFERENCE)


def test_baseline_revision():
    check(assess(expected_baseline_revision=2), O.REJECTED, F.BASELINE_REVISION_MISMATCH)


@pytest.mark.parametrize('name', ['protection','integrity','baseline','inventory'])
def test_boundary_tamper(name):
    d=setup(); object.__setattr__(d[name], 'operationally_authorized', True)
    check(assess(d), O.REJECTED, F.INVALID_REFERENCE)


@pytest.mark.parametrize('field,value', [('baseline_revision',0), ('storage_revision',True),
    ('key_revision',0), ('baseline_id','a/b'), ('profile_reference',''), ('key_issuer_reference','a b'), ('key_id','a/b')])
def test_baseline_validation(field,value):
    with pytest.raises((TypeError,ValueError)):
        replace(setup()['baseline'], **{field:value})


def test_detach():
    d=setup(); b=d['baseline']; copy=replace(b)
    assert copy == b and copy.scope is not b.scope and copy.policy is not b.policy and copy.expected_integrity is not b.expected_integrity
    with pytest.raises((AttributeError,TypeError)):
        copy.baseline_revision=2


@pytest.mark.parametrize('which', ['scope','integrity','policy'])
def test_baseline_scope(which):
    b=setup()['baseline']; scope=replace(b.scope, copy_revision=2)
    changes={'scope':dict(scope=scope), 'integrity':dict(expected_integrity=replace(b.expected_integrity,scope=scope)),
             'policy':dict(policy=replace(b.policy,scope=replace(b.policy.scope,asset_version=2)))}[which]
    with pytest.raises(ValueError): replace(b,**changes)


@pytest.mark.parametrize('field', ['integrity','policy'])
def test_baseline_chronology(field):
    b=setup()['baseline']; changes={'integrity':dict(expected_integrity=replace(b.expected_integrity,observed_at=T)),
        'policy':dict(policy=replace(b.policy,effective_at=T))}[field]
    with pytest.raises(ValueError): replace(b,**changes)


@pytest.mark.parametrize('field,value', [('copy_revision',2),('copy_id','copy-b')])
def test_report_scope(field,value):
    d=setup(); i=d['integrity']; p=d['protection']; scope=replace(i.scope,**{field:value})
    check(assess(d,integrity=replace(i,scope=scope)), O.REJECTED,F.SCOPE_MISMATCH)
    check(assess(d,protection=replace(p,storage=replace(p.storage,scope=scope),key=replace(p.key,scope=scope))), O.REJECTED,F.SCOPE_MISMATCH)


@pytest.mark.parametrize('name',['protection','integrity'])
def test_future(name):
    d=setup(); check(assess(d,**{name:replace(d[name],observed_at=T+timedelta(microseconds=1))}),O.REJECTED,F.FUTURE_REFERENCE)


def test_future_baseline():
    d=setup(); check(assess(d,baseline=replace(d['baseline'],effective_at=T+timedelta(seconds=1))),O.REJECTED,F.FUTURE_REFERENCE)


def test_not_effective():
    d=setup(); check(assess(d,integrity=replace(d['integrity'],observed_at=OLD-timedelta(seconds=1))),O.REJECTED,F.BASELINE_NOT_EFFECTIVE)


@pytest.mark.parametrize('field,value',[('manifest_id','manifest-b'),('manifest_revision',2)])
def test_manifest(field,value):
    d=setup();check(assess(d,integrity=replace(d['integrity'],**{field:value})),O.REJECTED,F.MANIFEST_MISMATCH)


@pytest.mark.parametrize('field,value',[('storage_reference','store-b'),('storage_revision',2),('state',m.DataState.IN_USE),('observed_at',T-timedelta(seconds=1))])
def test_storage_conflict(field,value):
    d=setup(); p=d['protection'];check(assess(d,protection=replace(p,storage=replace(p.storage,**{field:value}))),O.REJECTED,F.STORAGE_REFERENCE_CONFLICT)


@pytest.mark.parametrize('state', [m.DataLifecycle.UNKNOWN,m.DataLifecycle.RETIRED,m.DataLifecycle.INACTIVE,m.DataLifecycle.DISCOVERED])
def test_lifecycle(state):
    d=setup(); i=d['inventory']; check(assess(d,inventory=replace(i,assets=(replace(i.assets[0],lifecycle=state),))),O.UNKNOWN,F.INVENTORY_UNRESOLVED)


def test_inventory_revision():
    check(assess(expected_inventory_revision=2),O.UNKNOWN,F.INVENTORY_UNRESOLVED)


def test_unknown_class():
    d=setup();i=d['inventory'];check(assess(d,inventory=replace(i,classifications=(replace(i.classifications[0],classification=m.DataClassification.UNKNOWN),))),O.UNKNOWN,F.INVENTORY_UNRESOLVED)


def test_unknown_copy():
    d=setup();check(assess(d,inventory=replace(d['inventory'],storage=())),O.UNKNOWN,F.INVENTORY_UNRESOLVED)


@pytest.mark.parametrize('field,value,outcome,finding', [
    ('protection',m.ReportedState.ABSENT_REPORTED,O.INDICATORS_PRESENT,F.PROTECTION_ABSENT_REPORTED),
    ('protection',m.ReportedState.UNKNOWN,O.UNKNOWN,F.PROTECTION_UNKNOWN),
    ('profile_reference',None,O.UNKNOWN,F.PROFILE_UNKNOWN),
    ('profile_reference','other-profile',O.INDICATORS_PRESENT,F.PROFILE_MISMATCH),
    ('key',None,O.UNKNOWN,F.KEY_UNKNOWN)])
def test_protection_indicators(field,value,outcome,finding):
    d=setup();check(assess(d,protection=replace(d['protection'],**{field:value})),outcome,finding)


@pytest.mark.parametrize('state,outcome,finding',[(m.KeyLifecycle.UNKNOWN,O.UNKNOWN,F.KEY_UNKNOWN),
    (m.KeyLifecycle.INACTIVE,O.INDICATORS_PRESENT,F.KEY_INACTIVE),
    (m.KeyLifecycle.REVOKED,O.INDICATORS_PRESENT,F.KEY_REVOKED),
    (m.KeyLifecycle.RETIRED,O.INDICATORS_PRESENT,F.KEY_RETIRED)])
def test_key_lifecycle(state,outcome,finding):
    d=setup();p=d['protection'];check(assess(d,protection=replace(p,key=replace(p.key,lifecycle=state))),outcome,finding)


@pytest.mark.parametrize('field,value',[('key_issuer_reference','other-issuer'),('key_id','other-key'),('key_revision',2)])
def test_key_revision(field,value):
    d=setup();p=d['protection'];check(assess(d,protection=replace(p,key=replace(p.key,**{field:value}))),O.INDICATORS_PRESENT,F.KEY_REFERENCE_MISMATCH)


@pytest.mark.parametrize('seconds,outcome,finding',[(299,O.MATCH_REPORTED,F.REFERENCES_MATCH),(300,O.UNKNOWN,F.KEY_STALE),(301,O.UNKNOWN,F.KEY_STALE)])
def test_key_freshness(seconds,outcome,finding):
    d=setup();p=d['protection'];check(assess(d,protection=replace(p,key=replace(p.key,observed_at=T-timedelta(seconds=seconds)))),outcome,finding)


@pytest.mark.parametrize('seconds,outcome,finding',[(299,O.MATCH_REPORTED,F.REFERENCES_MATCH),(300,O.UNKNOWN,F.STALE_INTEGRITY),(301,O.UNKNOWN,F.STALE_INTEGRITY)])
def test_integrity_freshness(seconds,outcome,finding):
    d=setup();check(assess(d,integrity=replace(d['integrity'],observed_at=T-timedelta(seconds=seconds))),outcome,finding)


def test_digest_mismatch():
    d=setup();check(assess(d,integrity=replace(d['integrity'],reported_sha256='b'*64)),O.INDICATORS_PRESENT,F.DIGEST_MISMATCH)


def test_mixed_indicators_and_unknown():
    d=setup();p=replace(d['protection'],protection=m.ReportedState.UNKNOWN,profile_reference='profile-b',key=None)
    check(assess(d,protection=p,integrity=replace(d['integrity'],reported_sha256='b'*64)),O.INDICATORS_PRESENT,
        F.PROTECTION_UNKNOWN,F.PROFILE_MISMATCH,F.KEY_UNKNOWN,F.DIGEST_MISMATCH)


def test_stale_key_not_current_indicator():
    d=setup();p=d['protection'];key=replace(p.key,observed_at=T-timedelta(seconds=300),lifecycle=m.KeyLifecycle.REVOKED)
    check(assess(d,protection=replace(p,key=key)),O.UNKNOWN,F.KEY_STALE)


@pytest.mark.parametrize('kwargs',[dict(findings=()),dict(findings=(F.REFERENCES_MATCH,F.REFERENCES_MATCH)),
    dict(inventory_revision=None),dict(outcome=O.UNKNOWN),dict(findings=(F.DIGEST_MISMATCH,)),dict(outcome=O.UNAVAILABLE)])
def test_invalid_assessment(kwargs):
    with pytest.raises((TypeError,ValueError)):
        replace(assess(),**kwargs)


def test_no_sensitive_projection():
    d=setup(); r=assess(d)
    assert not any(hasattr(r,n) for n in ('key','key_id','reported_sha256','scope','protection','integrity','baseline'))
