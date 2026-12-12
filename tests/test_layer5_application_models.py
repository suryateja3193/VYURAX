from dataclasses import FrozenInstanceError, fields, replace
from datetime import datetime, timedelta, timezone

import pytest

from backend.app.models import layer5_application_models as M

NOW = datetime(2026, 12, 12, tzinfo=timezone.utc)
KEY = M.ApplicationKey('issuer-1', 'application-1')
SCOPE = M.DeploymentScope(KEY, 1, 'deployment-1', 2)
ROUTE = M.RouteReference(SCOPE, 'service-1', 'route-1', M.RequestMethod.POST, 3, NOW)
POLICY = M.PolicyReference(SCOPE, 'policy-1', 4, NOW)
DEPENDENCY = M.DependencyReference(SCOPE, 'manifest-1', 5, 'package-1', '1.2.3+build', 'a'*64, NOW)


def records():
    return (
        M.ApplicationReference(KEY, M.ApplicationKind.API_SERVICE, M.ApplicationLifecycle.ACTIVE, 1, NOW),
        SCOPE,
        M.DeploymentReference(SCOPE, M.ApplicationLifecycle.ACTIVE, '1.0', NOW),
        ROUTE,
        POLICY,
        M.RequestReference(ROUTE, POLICY, 'request-1', M.ContentKind.JSON, 10, M.ValidationState.REPORTED_VALID, NOW, NOW),
        M.ConfigurationReference(SCOPE, 'manifest-1', 6, 'b'*64, NOW),
        DEPENDENCY,
        M.VulnerabilityReference(DEPENDENCY, 'CVE-2026-12345', 'source-1', NOW),
        M.ObservationReference(SCOPE, 'source-1', 'event-1', M.ObservationOrigin.REPORTED, NOW, NOW, 'evidence-1', 'c'*64),
    )


@pytest.mark.parametrize('index', range(10))
def test_reference_boundaries(index):
    value = records()[index]
    for item in fields(M.ReferenceBoundary):
        assert getattr(value, item.name) is item.default
    with pytest.raises(FrozenInstanceError):
        value.operationally_authorized = True
    with pytest.raises(TypeError):
        type(value)(**{f.name: getattr(value, f.name) for f in fields(value) if f.init}, operationally_authorized=True)
    assert not hasattr(value, '__dict__')


@pytest.mark.parametrize('bad', ['', ' ', ' a', 'a ', 'a/b', 'a%2f', 'a?b', 'a#b', 'a\\b', 'a\x00b', 'é', 'a'*129, 1, True, None])
def test_invalid_opaque_identifiers(bad):
    with pytest.raises(ValueError):
        M.ApplicationKey('issuer-1', bad)
    with pytest.raises(ValueError):
        replace(ROUTE, route_id=bad)


@pytest.mark.parametrize('value', ['a', 'A-_.:9', 'a'*128])
def test_identifier_boundaries(value):
    assert M.ApplicationKey(value, value).application_id == value


@pytest.mark.parametrize('bad', [0, -1, True, False, 1.0, '1', None, M.MAX_REVISION+1])
def test_revision_rejection(bad):
    for value, field in ((records()[0], 'revision'), (SCOPE, 'application_revision'), (SCOPE, 'deployment_revision'), (ROUTE, 'route_revision'), (POLICY, 'policy_revision'), (records()[6], 'configuration_revision'), (DEPENDENCY, 'manifest_revision')):
        with pytest.raises(ValueError):
            replace(value, **{field: bad})


@pytest.mark.parametrize('valid', [1, M.MAX_REVISION])
def test_revision_bounds(valid):
    assert replace(SCOPE, deployment_revision=valid).deployment_revision == valid


@pytest.mark.parametrize('bad', ['a'*63, 'a'*65, 'A'*64, 'g'*64, b'a'*64, None, 'a'*64+'\n'])
def test_digest_rejection(bad):
    for value, field in ((records()[6], 'reported_sha256'), (DEPENDENCY, 'reported_sha256'), (records()[9], 'reported_evidence_sha256')):
        with pytest.raises(ValueError):
            replace(value, **{field: bad})


@pytest.mark.parametrize('bad', [None, 1, '2026-12-12', datetime(2026, 12, 12)])
def test_timestamp_rejection(bad):
    for value in records():
        for field in ('observed_at', 'effective_at', 'occurred_at'):
            if hasattr(value, field):
                with pytest.raises(ValueError):
                    replace(value, **{field: bad})


@pytest.mark.parametrize('offset', [-8, 0, 5, 14])
def test_timestamp_normalization(offset):
    equivalent = NOW.astimezone(timezone(timedelta(hours=offset)))
    value = replace(ROUTE, observed_at=equivalent)
    assert value == ROUTE and value.observed_at.tzinfo is timezone.utc


@pytest.mark.parametrize('index,field,bad', [(0,'kind','API_SERVICE'), (0,'lifecycle','ACTIVE'), (2,'lifecycle',M.ApplicationKind.API_SERVICE), (3,'method','POST'), (5,'content_kind','JSON'), (5,'validation','REPORTED_VALID'), (9,'origin','REPORTED')])
def test_enum_type_rejection(index,field,bad):
    with pytest.raises(TypeError):
        replace(records()[index], **{field:bad})


@pytest.mark.parametrize('method', list(M.RequestMethod))
def test_method_enum(method):
    assert replace(ROUTE, method=method).method is method


@pytest.mark.parametrize('field,value', [('application',M.ApplicationKey('other','application-1')), ('application_revision',2), ('deployment_id','other'), ('deployment_revision',3)])
def test_cross_scope_rejection(field,value):
    policy = replace(POLICY, scope=replace(SCOPE, **{field:value}))
    with pytest.raises(ValueError):
        replace(records()[5], policy=policy)


@pytest.mark.parametrize('bad', [-1, True, 1.0, '0', M.MAX_CONTENT_BYTES+1])
def test_content_length_rejection(bad):
    with pytest.raises(ValueError):
        replace(records()[5], reported_content_bytes=bad)


@pytest.mark.parametrize('size', [None, 0, M.MAX_CONTENT_BYTES])
def test_content_length_bounds(size):
    assert replace(records()[5], reported_content_bytes=size).reported_content_bytes == size


def test_no_content_conflict():
    with pytest.raises(ValueError):
        replace(records()[5], content_kind=M.ContentKind.NONE_REPORTED)
    assert replace(records()[5], content_kind=M.ContentKind.NONE_REPORTED, reported_content_bytes=0).reported_content_bytes == 0


@pytest.mark.parametrize('index', [5, 9])
def test_event_time_order(index):
    with pytest.raises(ValueError):
        replace(records()[index], observed_at=NOW-timedelta(seconds=1))


@pytest.mark.parametrize('field', ['route','policy'])
def test_request_context_time(field):
    value = records()[5]
    future = NOW+timedelta(seconds=1)
    context = replace(value.route, observed_at=future) if field=='route' else replace(value.policy, effective_at=future)
    with pytest.raises(ValueError):
        replace(value, **{field:context})


@pytest.mark.parametrize('bad', ['', '1 2', '1/2', '1%2', 'v'*129, None, 1])
def test_version_rejection(bad):
    with pytest.raises(ValueError):
        replace(DEPENDENCY, version=bad)
    with pytest.raises(ValueError):
        replace(records()[2], release_version=bad)


@pytest.mark.parametrize('index,field,bad', [(0,'key',SCOPE), (1,'application','app'), (2,'scope',KEY), (3,'scope',KEY), (4,'scope',KEY), (5,'route',POLICY), (5,'policy',ROUTE), (6,'scope',KEY), (7,'scope',KEY), (8,'dependency',ROUTE), (9,'scope',KEY)])
def test_type_substitution(index,field,bad):
    with pytest.raises(TypeError):
        replace(records()[index], **{field:bad})


def test_nested_detachment():
    key = M.ApplicationKey('issuer-2','app-2')
    scope = M.DeploymentScope(key,1,'dep-2',1)
    route = replace(ROUTE,scope=scope)
    policy = replace(POLICY,scope=scope)
    request = replace(records()[5],route=route,policy=policy)
    assert request.route is not route and request.route.scope is not scope
    object.__setattr__(key,'application_id','changed')
    object.__setattr__(scope,'deployment_id','changed')
    object.__setattr__(route,'route_id','changed')
    assert request.route.scope.application.application_id == 'app-2'
    assert request.route.scope.deployment_id == 'dep-2'
    assert request.route.route_id == 'route-1'


@pytest.mark.parametrize('flag', [item.name for item in fields(M.ReferenceBoundary)])
def test_forged_nested_authority(flag):
    scope = replace(SCOPE)
    object.__setattr__(scope,flag,not getattr(scope,flag))
    with pytest.raises(ValueError):
        replace(ROUTE,scope=scope)


def test_forged_nested_identifier():
    key = replace(KEY)
    object.__setattr__(key,'application_id','invalid/path')
    with pytest.raises(ValueError):
        replace(SCOPE,application=key)


def test_vulnerability_reference_not_confirmation():
    value = records()[8]
    assert value.exploitability_established is False and value.compromise_confirmed is False
    with pytest.raises(ValueError):
        replace(value,observed_at=NOW-timedelta(seconds=1))


def test_no_raw_payload_fields():
    names = {f.name for f in fields(M.RequestReference)}
    assert not names.intersection({'body','headers','cookies','token','credential','url','raw_request','raw_evidence'})
