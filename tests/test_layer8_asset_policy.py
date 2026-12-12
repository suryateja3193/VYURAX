from dataclasses import replace
from datetime import timedelta
import pytest
from test_layer8_critical_asset_inventory import NOW, asset
from backend.app.core.layer8_critical_asset_inventory import CriticalAssetInventory
from backend.app.core.layer8_asset_policy import (
    Action, Effect, PolicyState, AccessContext, PolicyRule, AssetPolicy, assess_asset_policy,
)
from backend.app.models.layer8_critical_asset_models import AssetKey, AssetScope


def policy_fixture():
    item = asset()
    request = AccessContext(item.scope, 'principal', Action.READ, NOW)
    rule = PolicyRule('principal', Action.READ, Effect.ALLOW_REFERENCE)
    policy = AssetPolicy(item.scope, 'policy', 1, NOW, (rule,))
    return dict(inventory=CriticalAssetInventory((item,)), request=request, policy=policy,
                expected_policy_reference='policy', expected_policy_revision=1, now=NOW)


@pytest.mark.parametrize('rules,state', [
    ((), PolicyState.DENIED),
    ((PolicyRule('other', Action.READ, Effect.ALLOW_REFERENCE),), PolicyState.DENIED),
    ((PolicyRule('principal', Action.MODIFY, Effect.ALLOW_REFERENCE),), PolicyState.DENIED),
    ((PolicyRule('principal', Action.READ, Effect.DENY_REFERENCE),), PolicyState.DENIED),
    ((PolicyRule('principal', Action.READ, Effect.ALLOW_REFERENCE),), PolicyState.ADVISORY_MATCH),
    ((PolicyRule('principal', Action.READ, Effect.ALLOW_REFERENCE), PolicyRule('principal', Action.READ, Effect.DENY_REFERENCE)), PolicyState.DENIED),
])
def test_policy_rules(rules, state):
    kw = policy_fixture(); kw['policy'] = replace(kw['policy'], rules=rules)
    result = assess_asset_policy(**kw)
    assert result.state is state
    assert result.reference_only and result.human_review_required and not result.asset_access_granted


@pytest.mark.parametrize('field,age,state', [
    ('request', 300, PolicyState.ADVISORY_MATCH), ('request', 301, PolicyState.UNKNOWN),
    ('request', -1, PolicyState.REJECTED), ('policy', 301, PolicyState.UNKNOWN),
    ('policy', -1, PolicyState.REJECTED), ('policy', 300, PolicyState.ADVISORY_MATCH),
])
def test_policy_freshness(field, age, state):
    kw = policy_fixture(); kw[field] = replace(kw[field], observed_at=NOW-timedelta(seconds=age))
    assert assess_asset_policy(**kw).state is state


@pytest.mark.parametrize('field,value,state', [
    ('expected_policy_revision', 2, PolicyState.REJECTED), ('expected_policy_revision', True, PolicyState.REJECTED),
    ('expected_policy_reference', 'other', PolicyState.REJECTED), ('policy', None, PolicyState.UNKNOWN),
    ('request', None, PolicyState.REJECTED), ('inventory', CriticalAssetInventory(()), PolicyState.UNKNOWN),
])
def test_policy_binding(field, value, state):
    kw = policy_fixture(); kw[field] = value
    assert assess_asset_policy(**kw).state is state


def test_policy_inventory_revision_mismatch():
    kw = policy_fixture(); kw['inventory'] = CriticalAssetInventory((asset(2),))
    assert assess_asset_policy(**kw).state is PolicyState.REJECTED


def test_policy_cross_scope_rejected():
    kw = policy_fixture(); kw['policy'] = replace(kw['policy'], scope=AssetScope(AssetKey('other','asset'),1))
    assert assess_asset_policy(**kw).state is PolicyState.REJECTED


def test_policy_forged_boundary_rejected():
    kw = policy_fixture(); object.__setattr__(kw['policy'], 'asset_access_granted', True)
    assert assess_asset_policy(**kw).state is PolicyState.REJECTED


@pytest.mark.parametrize('rules', [[], (None,), (PolicyRule('principal',Action.READ,Effect.ALLOW_REFERENCE),)*257])
def test_policy_rule_bounds(rules):
    with pytest.raises(ValueError):
        replace(policy_fixture()['policy'], rules=rules)
