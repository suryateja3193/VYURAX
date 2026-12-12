from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone
import pytest
from backend.app.models.layer7_infrastructure_models import (
    identifier, revision, utc, digest_reference, detached, AssetKey, AssetScope,
    InfrastructureAsset, AssetKind, Criticality, Lifecycle, ManagementBoundary,
    AccountReference, ContextReference, ContextKind, AdministrativeRequest,
    AdministrativeAction, SessionReference, SessionState, ConfigurationReference,
    OperationObservation, MAX_REVISION,
)

T = datetime(2026, 1, 1, tzinfo=timezone.utc)
S = AssetScope(AssetKey('issuer-a', 'asset-a'), 1)


def request():
    account = AccountReference(S, 'identity-issuer', 'account-a', 1, Lifecycle.ACTIVE, T)
    boundary = ManagementBoundary(S, 'boundary-a', 1, T)
    contexts = [ContextReference(k, 'context-issuer', 'context-'+k.value, 1, T) for k in ContextKind]
    return AdministrativeRequest(account, boundary, AdministrativeAction.READ_CONFIGURATION, 'purpose-a', T, *contexts)


@pytest.mark.parametrize('value', [None, True, 1, '', ' ', 'a/b', 'a\\b', 'a\n', 'a@b', 'a'*129, 'é', '.abc'])
def test_invalid_identifier(value):
    with pytest.raises(ValueError):
        identifier(value)


@pytest.mark.parametrize('value', ['a', 'A-1:2.3_4', 'a'*128])
def test_valid_identifier(value):
    assert identifier(value) == value


@pytest.mark.parametrize('value', [None, True, False, 0, -1, 1.0, '1', MAX_REVISION+1])
def test_invalid_revision(value):
    with pytest.raises(ValueError):
        revision(value)


@pytest.mark.parametrize('value', [1, MAX_REVISION])
def test_valid_revision(value):
    assert revision(value) == value


@pytest.mark.parametrize('value', [None, '2026-01-01', T.replace(tzinfo=None), T.astimezone(timezone(timedelta(hours=1)))])
def test_invalid_timestamp(value):
    with pytest.raises(ValueError):
        utc(value)


@pytest.mark.parametrize('value', [None, b'a'*64, 'A'*64, 'g'*64, 'a'*63, 'a'*65])
def test_invalid_digest(value):
    with pytest.raises(ValueError):
        digest_reference(value)


def test_metadata_and_detachment():
    key = AssetKey('issuer-a', 'asset-a')
    scope = AssetScope(key, 1)
    asset = InfrastructureAsset(scope, AssetKind.MANAGEMENT_PLANE, Criticality.CRITICAL, Lifecycle.ACTIVE, T)
    assert asset.scope is not scope and asset.scope.asset is not key
    assert asset.reference_only and asset.human_review_required
    assert not asset.operational_execution_authorized and not asset.privileged_access_granted
    assert not asset.administrative_command_executed and not asset.live_infrastructure_collection_verified
    with pytest.raises(FrozenInstanceError):
        asset.lifecycle = Lifecycle.RETIRED
    object.__setattr__(key, 'asset_id', 'changed')
    assert asset.scope.asset.asset_id == 'asset-a'


@pytest.mark.parametrize('field,value', [('kind','MANAGEMENT_PLANE'), ('criticality','CRITICAL'), ('lifecycle','ACTIVE'), ('scope',{}), ('observed_at',None)])
def test_asset_exact_types(field, value):
    asset = InfrastructureAsset(S, AssetKind.MANAGEMENT_PLANE, Criticality.CRITICAL, Lifecycle.ACTIVE, T)
    with pytest.raises(ValueError):
        replace(asset, **{field:value})


@pytest.mark.parametrize('name', ['identity','authorization','workload','application'])
def test_context_kind_and_time(name):
    req = request()
    context = getattr(req,name)
    wrong = next(k for k in ContextKind if k is not context.kind)
    with pytest.raises(ValueError):
        replace(req, **{name:replace(context,kind=wrong)})
    with pytest.raises(ValueError):
        replace(req, **{name:replace(context,observed_at=T+timedelta(seconds=1))})


def test_request_scope_and_detachment():
    req = request()
    assert req.account.scope == req.boundary.scope
    other = replace(req.boundary,scope=replace(S,revision=2))
    with pytest.raises(ValueError):
        replace(req,boundary=other)
    copy = detached(req, AdministrativeRequest)
    assert copy == req and copy.account is not req.account and copy.identity is not req.identity


def test_tampered_boundary_rejected():
    req = request()
    object.__setattr__(req.account,'privileged_access_granted',True)
    with pytest.raises(ValueError):
        detached(req, AdministrativeRequest)


@pytest.mark.parametrize('field,value', [('action','READ_CONFIGURATION'),('purpose_reference','/path'),('observed_at',T-timedelta(seconds=1))])
def test_request_invalid(field,value):
    with pytest.raises(ValueError):
        replace(request(),**{field:value})


def test_session_chronology():
    req = request()
    session = SessionReference(req,'session-a',1,SessionState.OPEN_REPORTED,T,T,T+timedelta(seconds=60))
    assert not session.privileged_access_granted
    for field,value in [('opened_at',T-timedelta(seconds=1)),('observed_at',T-timedelta(seconds=1)),('expires_at',T),('state','OPEN_REPORTED')]:
        with pytest.raises(ValueError):
            replace(session,**{field:value})


def test_config_reference():
    config = ConfigurationReference(S,'config-a',1,'a'*64,T)
    assert config.reported_sha256 == 'a'*64
    with pytest.raises(ValueError):
        replace(config,reported_sha256='g'*64)


def test_operation_observation():
    event = OperationObservation(request(),'event-a','source-a',T,T,'b'*64)
    assert not event.operational_evidence_authenticated
    for field,value in [('occurred_at',T-timedelta(seconds=1)),('observed_at',T-timedelta(seconds=1)),('event_id','/path'),('reported_evidence_sha256','bad')]:
        with pytest.raises(ValueError):
            replace(event,**{field:value})
