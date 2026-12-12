from dataclasses import FrozenInstanceError, fields, replace
from datetime import datetime, timedelta, timezone

import pytest

from backend.app.models import layer6_data_models as m

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
LATER = NOW + timedelta(seconds=1)
DIGEST = 'a' * 64


def records():
    key = m.DataAssetKey('issuer', 'asset')
    scope = m.DataAssetScope(key, 1)
    copy = m.DataCopyScope(scope, 'copy', 1)
    policy = m.PolicyReference(scope, 'policy', 1, 'classification', 1, NOW)
    ctx = m.ContextReference(m.ContextKind.PRINCIPAL, 'issuer', 'context', 1, NOW)
    access = m.AccessReference(policy, 'request', m.DataAction.READ, 'purpose',
                               m.DestinationCategory.NOT_APPLICABLE, NOW, LATER,
                               principal=ctx, authorization=replace(ctx,kind=m.ContextKind.AUTHORIZATION),
                               workload=replace(ctx,kind=m.ContextKind.WORKLOAD), application=replace(ctx,kind=m.ContextKind.APPLICATION),
                               copy_scope=copy)
    storage = m.StorageReference(copy, 'storage', 1, m.DataState.AT_REST, NOW)
    keyref = m.KeyReference(copy, 'key-issuer', 'key', 1, m.KeyLifecycle.ACTIVE, NOW)
    return {
        'asset': m.DataAssetReference(scope, m.DataLifecycle.ACTIVE, NOW),
        'classification': m.ClassificationReference(scope, 'classification', 1, m.DataClassification.UNKNOWN, NOW),
        'storage': storage, 'policy': policy, 'context': ctx, 'access': access,
        'retention': m.RetentionReference(policy, 'obligation', 1, LATER, m.DisposalState.UNKNOWN, NOW),
        'key': keyref,
        'protection': m.ProtectionReference(storage, m.ReportedState.PRESENT_REPORTED, 'profile', keyref, LATER),
        'integrity': m.IntegrityReference(copy, 'manifest', 1, DIGEST, NOW),
        'observation': m.ObservationReference(access, 'source', 'event', m.ObservationOrigin.SYNTHETIC_LABORATORY, NOW, LATER, 'evidence', DIGEST),
    }


@pytest.mark.parametrize('name', tuple(records()))
def test_reference_boundary_and_immutable(name):
    record = records()[name]
    for f in fields(m.ReferenceBoundary):
        assert getattr(record, f.name) is f.default
    with pytest.raises((FrozenInstanceError, AttributeError)):
        setattr(record, next(f.name for f in fields(record) if f.init), None)
    assert m._copy(record, type(record)) == record
    assert m._copy(record, type(record)) is not record


@pytest.mark.parametrize('bad', ['', ' a', 'a ', 'a/b', 'a\\b', 'a@b', 'a?b', 'a=b', 'a\n', 'é', 'a'*129, 1, True, None, b'asset'])
def test_invalid_identifier(bad):
    with pytest.raises((ValueError, TypeError)):
        m.DataAssetKey('issuer', bad)


@pytest.mark.parametrize('bad', [0, -1, 2**63, True, 1.0, '1', None])
def test_invalid_version(bad):
    with pytest.raises((ValueError, TypeError)):
        m.DataAssetScope(m.DataAssetKey('issuer', 'asset'), bad)


@pytest.mark.parametrize('bad', ['', 'A'*64, 'g'*64, 'a'*63, 'a'*65, b'a'*64, None])
def test_invalid_digest(bad):
    with pytest.raises((ValueError, TypeError)):
        replace(records()['integrity'], reported_sha256=bad)


@pytest.mark.parametrize('name,field', [('asset','lifecycle'), ('classification','classification'),
    ('storage','state'), ('access','action'), ('access','destination'), ('retention','disposal'),
    ('key','lifecycle'), ('protection','protection'), ('observation','origin')])
def test_exact_enums(name, field):
    record = records()[name]
    with pytest.raises(TypeError):
        replace(record, **{field: getattr(record,field).value})


@pytest.mark.parametrize('name,field', [('asset','observed_at'), ('classification','observed_at'),
    ('storage','observed_at'), ('policy','effective_at'), ('context','observed_at'),
    ('access','occurred_at'), ('retention','retain_until'), ('key','observed_at'),
    ('protection','observed_at'), ('integrity','observed_at'), ('observation','observed_at')])
def test_naive_time_rejected(name, field):
    with pytest.raises(ValueError):
        replace(records()[name], **{field: NOW.replace(tzinfo=None)})


@pytest.mark.parametrize('field', ['principal','authorization','workload','application'])
def test_independent_context_time_and_type(field):
    ref = records()['access']
    with pytest.raises(ValueError):
        replace(ref, **{field: replace(getattr(ref,field), observed_at=LATER)})
    with pytest.raises(TypeError):
        replace(ref, **{field: 'context'})
    assert getattr(replace(ref, **{field: None}),field) is None


@pytest.mark.parametrize('bad', [-1, True, 2**63, '0', 1.0])
def test_reported_bytes_bounds(bad):
    with pytest.raises((TypeError,ValueError)):
        replace(records()['access'], reported_bytes=bad)


@pytest.mark.parametrize('valid', [None,0,1,2**63-1])
def test_reported_bytes_valid(valid):
    assert replace(records()['access'], reported_bytes=valid).reported_bytes == valid


@pytest.mark.parametrize('action', [m.DataAction.TRANSFER,m.DataAction.EXPORT])
def test_destination_required(action):
    with pytest.raises(ValueError):
        replace(records()['access'],action=action)
    assert replace(records()['access'],action=action,destination=m.DestinationCategory.UNKNOWN).destination is m.DestinationCategory.UNKNOWN


@pytest.mark.parametrize('name,updates', [
    ('access', {'observed_at':NOW-timedelta(seconds=1)}),
    ('retention', {'retain_until':NOW-timedelta(seconds=1)}),
    ('retention', {'observed_at':NOW-timedelta(seconds=1)}),
    ('protection', {'observed_at':NOW-timedelta(seconds=1)}),
    ('observation', {'occurred_at':LATER}),
    ('observation', {'observed_at':NOW}),
])
def test_invalid_chronology(name,updates):
    with pytest.raises(ValueError):
        replace(records()[name],**updates)


def test_policy_effective_at_event():
    ref = records()['access']
    with pytest.raises(ValueError):
        replace(ref,policy=replace(ref.policy,effective_at=LATER))


def test_key_scope_and_time():
    ref = records()['protection']
    with pytest.raises(ValueError):
        replace(ref,key=replace(ref.key,scope=replace(ref.key.scope,copy_revision=2)))
    with pytest.raises(ValueError):
        replace(ref,key=replace(ref.key,observed_at=LATER+timedelta(seconds=1)))


def test_missing_protection_context_not_permission():
    ref = replace(records()['protection'],key=None,profile_reference=None)
    assert ref.key is None and ref.profile_reference is None and not ref.live_encryption_verified


def test_detached_nested_reference_and_boundary_revalidation():
    ref = records()['observation']
    copied = m._copy(ref,type(ref))
    assert copied.access is not ref.access and copied.access.policy.scope.asset is not ref.access.policy.scope.asset
    object.__setattr__(ref.access,'data_access_granted',True)
    with pytest.raises(ValueError):
        m._copy(ref,type(ref))
    assert copied.access.data_access_granted is False


def test_utc_normalization():
    offset = timezone(timedelta(hours=5,minutes=30))
    ref = replace(records()['asset'],observed_at=NOW.astimezone(offset))
    assert ref.observed_at == NOW and ref.observed_at.tzinfo is timezone.utc


def test_unknown_classification_is_not_public():
    assert records()['classification'].classification is m.DataClassification.UNKNOWN
    assert m.DataClassification.UNKNOWN is not m.DataClassification.PUBLIC


def test_constructor_cannot_enable_authority_or_add_payload():
    ref = records()['access']
    with pytest.raises(TypeError):
        replace(ref, data_payload=b'synthetic')
    with pytest.raises((TypeError, ValueError)):
        replace(ref, operational_execution_authorized=True)


def test_contexts_detached_even_when_equal():
    ref = records()['access']
    assert ref.principal.context_id == ref.authorization.context_id
    assert ref.principal.kind is not ref.authorization.kind
    with pytest.raises(ValueError):
        replace(ref, authorization=ref.principal)


def test_maximum_revision_and_identifier():
    scope = m.DataAssetScope(m.DataAssetKey('issuer','a'*128),m.MAX_REVISION)
    assert scope.asset_version == m.MAX_REVISION


def test_copy_scope_binding():
    ref = records()['access']
    assert ref.copy_scope.asset == ref.policy.scope
    with pytest.raises(ValueError):
        replace(ref,copy_scope=replace(ref.copy_scope,asset=replace(ref.policy.scope,asset_version=2)))
    assert replace(ref,copy_scope=None).copy_scope is None
