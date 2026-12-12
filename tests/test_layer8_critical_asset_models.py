from dataclasses import FrozenInstanceError
from datetime import datetime, timedelta, timezone
import pytest
from backend.app.models.layer8_critical_asset_models import (
    AssetKey, AssetScope, CriticalAsset, AssetKind, Criticality, Lifecycle,
    RecoveryObjective, IntegrityReference, detached, fresh, MAX_REVISION,
)

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
KEY = AssetKey('issuer', 'asset')
SCOPE = AssetScope(KEY, 1)


def asset(**changes):
    values = dict(scope=SCOPE, kind=AssetKind.ESSENTIAL_SERVICE,
                  criticality=Criticality.CRITICAL, lifecycle=Lifecycle.ACTIVE,
                  observed_at=NOW)
    values.update(changes)
    return CriticalAsset(**values)


@pytest.mark.parametrize('value', ['', 'bad space', '../path', 'x'*129, 1, None, True])
def test_invalid_opaque_reference(value):
    with pytest.raises(ValueError):
        AssetKey('issuer', value)


@pytest.mark.parametrize('value', [0, -1, MAX_REVISION+1, True, 1.0, '1'])
def test_invalid_revision(value):
    with pytest.raises(ValueError):
        AssetScope(KEY, value)


@pytest.mark.parametrize('changes', [dict(kind='ESSENTIAL_SERVICE'), dict(criticality='CRITICAL'),
    dict(lifecycle='ACTIVE'), dict(scope=KEY), dict(observed_at=NOW.replace(tzinfo=None)),
    dict(dependency_references=[KEY]), dict(dependency_references=(KEY,)),
    dict(dependency_references=(AssetKey('i','a'),)*2),
    dict(dependency_references=tuple(AssetKey('i',str(i)) for i in range(65))),
    dict(dependency_references=('other',))])
def test_asset_contract_rejects_invalid_fields(changes):
    with pytest.raises(ValueError):
        asset(**changes)


@pytest.mark.parametrize('delta,expected', [(0, True), (300, True), (301, False), (-1, False)])
def test_freshness_boundary(delta, expected):
    assert fresh(NOW-timedelta(seconds=delta), NOW) is expected


def test_asset_reference_boundary():
    item = asset(dependency_references=(AssetKey('other','dep'),))
    assert item.reference_only and item.human_review_required
    assert not item.operational_execution_authorized and not item.live_asset_protection_verified
    assert not item.asset_access_granted and not item.recovery_executed
    assert not item.production_readiness_established and not item.source_provenance_authenticated
    with pytest.raises(FrozenInstanceError):
        item.lifecycle = Lifecycle.RETIRED
    assert item.scope is not SCOPE and item.scope.asset is not KEY


def test_detached_rejects_tampered_authority():
    item = asset()
    object.__setattr__(item, 'operational_execution_authorized', True)
    with pytest.raises(ValueError):
        detached(item, CriticalAsset)


@pytest.mark.parametrize('value', [-1, True, 1.5, 31536001, '1'])
def test_invalid_recovery_objective(value):
    with pytest.raises(ValueError):
        RecoveryObjective(SCOPE, value, 0, NOW)


def test_valid_recovery_objective_is_not_recovery_evidence():
    obj = RecoveryObjective(SCOPE, 60, 0, NOW)
    assert obj.maximum_outage_seconds == 60 and not obj.recovery_executed


@pytest.mark.parametrize('value', ['a'*63, 'A'*64, 'g'*64, None])
def test_invalid_integrity_digest(value):
    with pytest.raises(ValueError):
        IntegrityReference(SCOPE, value, 'a'*64, NOW)


def test_matching_digest_is_not_authenticated_integrity():
    obj = IntegrityReference(SCOPE, 'a'*64, 'a'*64, NOW)
    assert not obj.source_provenance_authenticated and not obj.live_asset_protection_verified
