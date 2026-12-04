import pytest

from backend.app.core.cadr_engine import (
    DefensiveStrategy,
    RotationStatus,
)
from backend.app.core.component_manager import (
    ComponentManager,
    ComponentRole,
    ComponentStatus,
    Formation,
    SecurityComponent,
)
from backend.app.core.event_store import EventStore
from backend.app.core.firewall_policy_engine import FirewallPolicyEngine
from backend.app.core.policy_validator import PolicyRule, PolicyValidator


@pytest.fixture
def firewall_setup(tmp_path):
    store = EventStore(tmp_path / "firewall_engine.db")
    manager = ComponentManager()

    for formation in (Formation.PRIMARY, Formation.SECONDARY):
        name = formation.value
        manager.register(
            SecurityComponent(
                component_id=f"L1-{name.upper()}-ACTIVE",
                layer_id=1,
                formation=formation,
                function="external_perimeter_defense",
                role=ComponentRole.ACTIVE,
                status=ComponentStatus.HEALTHY,
                config_verified=True,
            )
        )

    validator = PolicyValidator([
        PolicyRule(
            formation=formation,
            layer_id=1,
            allowed_enforcement_methods=frozenset({
                FirewallPolicyEngine.BLOCK_METHOD,
                FirewallPolicyEngine.REMOVE_METHOD,
            }),
            required_parameters=frozenset({"policy_id"}),
        )
        for formation in ("primary", "secondary")
    ])

    engine = FirewallPolicyEngine(validator, manager, store)

    return engine, store, manager


def make_strategy(
    action="BLOCK_HOST",
    target_ip="192.0.2.10",
    formation="primary",
    policy_id="FW-POLICY-001",
    action_id=None,
    component_id=None,
):
    method = FirewallPolicyEngine.ACTION_METHODS[action]

    parameters = {
        "policy_id": policy_id,
        "target_ip": target_ip,
    }

    if action_id is not None:
        parameters["action_id"] = action_id

    return DefensiveStrategy(
        strategy_id=f"{formation}_layer1_firewall_strategy",
        layer_id=1,
        formation=formation,
        enforcement_method=method,
        parameters=parameters,
        status=RotationStatus.ACTIVE,
        verified=True,
    )


def propose_block(engine, action_id="BLOCK-001"):
    return engine.propose_action(
        action_id=action_id,
        action="BLOCK_HOST",
        target_ip="192.0.2.10",
        formation="primary",
        component_id="L1-PRIMARY-ACTIVE",
        policy_id="FW-POLICY-001",
        strategy=make_strategy(),
    )


def apply_block(engine, action_id="BLOCK-001"):
    propose_block(engine, action_id)
    engine.approve_action(action_id, "operator-001")
    return engine.apply_action(action_id)


def propose_removal(engine, removal_id="REMOVE-001", source_id="BLOCK-001"):
    return engine.propose_action(
        action_id=removal_id,
        action="REMOVE_BLOCK",
        target_ip="192.0.2.10",
        formation="primary",
        component_id="L1-PRIMARY-ACTIVE",
        policy_id="FW-POLICY-001",
        strategy=make_strategy(
            action="REMOVE_BLOCK",
            action_id=source_id,
        ),
    )


def test_block_proposal_is_durable_and_dry_run(firewall_setup):
    engine, store, _ = firewall_setup

    result = propose_block(engine)

    assert result["state"] == "PROPOSED"
    assert result["dry_run"] is True
    assert result["host_firewall_modified"] is False

    history = store.get_firewall_action_history("BLOCK-001")
    assert [record["state"] for record in history] == ["PROPOSED"]


def test_block_cannot_be_applied_without_human_approval(firewall_setup):
    engine, _, _ = firewall_setup
    propose_block(engine)

    with pytest.raises(PermissionError, match="Human approval"):
        engine.apply_action("BLOCK-001")


def test_approved_block_is_simulated_without_host_changes(firewall_setup):
    engine, store, _ = firewall_setup
    propose_block(engine)

    approval = engine.approve_action("BLOCK-001", "operator-001")
    result = engine.apply_action("BLOCK-001")

    assert approval["state"] == "APPROVED"
    assert result["state"] == "APPLIED"
    assert result["dry_run"] is True
    assert result["host_firewall_modified"] is False

    history = store.get_firewall_action_history("BLOCK-001")
    assert [record["state"] for record in history] == [
        "PROPOSED",
        "APPROVED",
        "APPLIED",
    ]


def test_cidr_block_proposal_is_rejected(firewall_setup):
    engine, store, _ = firewall_setup

    with pytest.raises(ValueError, match="individual IPv4 or IPv6"):
        engine.propose_action(
            action_id="BLOCK-CIDR",
            action="BLOCK_HOST",
            target_ip="192.0.2.0/24",
            formation="primary",
            component_id="L1-PRIMARY-ACTIVE",
            policy_id="FW-POLICY-001",
            strategy=make_strategy(target_ip="192.0.2.0/24"),
        )

    assert store.get_firewall_action_history("BLOCK-CIDR") == []


def test_unapproved_enforcement_method_is_rejected(firewall_setup):
    engine, store, _ = firewall_setup
    strategy = make_strategy()
    strategy.enforcement_method = "ngfw_rule_set"

    with pytest.raises(PermissionError, match="does not match"):
        engine.propose_action(
            action_id="BLOCK-BAD-METHOD",
            action="BLOCK_HOST",
            target_ip="192.0.2.10",
            formation="primary",
            component_id="L1-PRIMARY-ACTIVE",
            policy_id="FW-POLICY-001",
            strategy=strategy,
        )

    assert store.get_firewall_action_history("BLOCK-BAD-METHOD") == []


def test_unverified_component_cannot_authorize_action(firewall_setup):
    engine, store, manager = firewall_setup
    component = manager.get_component("L1-PRIMARY-ACTIVE")

    assert component.config_verified is True
    assert component.component_generation == 0

    invalidated = manager.invalidate_component_trust(
        component.component_id,
        expected_generation=component.component_generation,
    )

    assert invalidated.config_verified is False
    assert invalidated.component_generation == 1
    assert invalidated.status is ComponentStatus.HEALTHY

    assert manager.get_component_snapshot(
        component.component_id
    ) == invalidated

    # The historical snapshot must remain unchanged.
    assert component.config_verified is True
    assert component.component_generation == 0

    with pytest.raises(PermissionError, match="configuration is not verified"):
        propose_block(engine)

    assert store.get_firewall_action_history("BLOCK-001") == []


def test_managed_block_can_be_proposed_for_removal(firewall_setup):
    engine, store, _ = firewall_setup
    apply_block(engine)

    result = propose_removal(engine)

    assert result["action"] == "REMOVE_BLOCK"
    assert result["state"] == "PROPOSED"

    history = store.get_firewall_action_history("REMOVE-001")
    assert len(history) == 1
    assert history[0]["state"] == "PROPOSED"


def test_removal_requires_an_existing_applied_vyurax_block(firewall_setup):
    engine, store, _ = firewall_setup

    with pytest.raises(PermissionError, match="not found"):
        propose_removal(engine)

    assert store.get_firewall_action_history("REMOVE-001") == []


def test_duplicate_pending_removal_is_rejected(firewall_setup):
    engine, _, _ = firewall_setup
    apply_block(engine)
    propose_removal(engine)

    with pytest.raises(PermissionError, match="already pending"):
        propose_removal(engine, removal_id="REMOVE-002")


def test_duplicate_applied_removal_is_rejected(firewall_setup):
    engine, _, _ = firewall_setup
    apply_block(engine)
    propose_removal(engine)

    engine.approve_action("REMOVE-001", "operator-001")
    result = engine.apply_action("REMOVE-001")

    assert result["state"] == "APPLIED"
    assert result["host_firewall_modified"] is False

    with pytest.raises(PermissionError, match="already pending"):
        propose_removal(engine, removal_id="REMOVE-002")

@pytest.mark.parametrize(
    "details",
    [
        "[]",
        "null",
        '"legacy"',
        "42",
    ],
)
def test_non_object_legacy_removal_details_are_ignored(
    firewall_setup,
    monkeypatch,
    details,
):
    engine, store, _ = firewall_setup
    apply_block(engine)

    monkeypatch.setattr(
        store,
        "get_firewall_action_records",
        lambda: [
            {
                "action": "REMOVE_BLOCK",
                "action_id": "LEGACY-REMOVE",
                "details": details,
            }
        ],
    )

    result = propose_removal(engine)

    assert result["state"] == "PROPOSED"
    assert result["action"] == "REMOVE_BLOCK"

def test_removal_requires_matching_original_component(firewall_setup):
    engine, store, manager = firewall_setup
    apply_block(engine)

    manager.register(
        SecurityComponent(
            component_id="L1-PRIMARY-OTHER",
            layer_id=1,
            formation=Formation.PRIMARY,
            function="external_perimeter_defense",
            role=ComponentRole.ACTIVE,
            status=ComponentStatus.HEALTHY,
            config_verified=True,
        )
    )

    with pytest.raises(PermissionError, match="component does not match"):
        engine.propose_action(
            action_id="REMOVE-WRONG-COMPONENT",
            action="REMOVE_BLOCK",
            target_ip="192.0.2.10",
            formation="primary",
            component_id="L1-PRIMARY-OTHER",
            policy_id="FW-POLICY-001",
            strategy=make_strategy(
                action="REMOVE_BLOCK",
                action_id="BLOCK-001",
            ),
        )

    assert store.get_firewall_action_history(
        "REMOVE-WRONG-COMPONENT"
    ) == []


def test_proposal_fails_when_audit_write_returns_false(firewall_setup):
    engine, store, _ = firewall_setup

    store.create_firewall_action_record = lambda **kwargs: False

    with pytest.raises(RuntimeError, match="proposal creation"):
        propose_block(engine)


def test_approval_fails_when_audit_write_returns_false(firewall_setup):
    engine, store, _ = firewall_setup
    propose_block(engine)

    store.append_firewall_action_transition = (
        lambda *args, **kwargs: False
    )

    with pytest.raises(RuntimeError, match="approval"):
        engine.approve_action("BLOCK-001", "operator-001")

    history = store.get_firewall_action_history("BLOCK-001")
    assert [record["state"] for record in history] == ["PROPOSED"]


def test_application_fails_when_audit_write_returns_false(firewall_setup):
    engine, store, _ = firewall_setup
    propose_block(engine)
    engine.approve_action("BLOCK-001", "operator-001")

    store.append_firewall_action_transition = (
        lambda *args, **kwargs: False
    )

    with pytest.raises(RuntimeError, match="simulated application"):
        engine.apply_action("BLOCK-001")

    history = store.get_firewall_action_history("BLOCK-001")
    assert [record["state"] for record in history] == [
        "PROPOSED",
        "APPROVED",
    ]


def test_concurrent_removal_proposals_across_event_stores(firewall_setup, tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    engine_one, store_one, manager = firewall_setup
    apply_block(engine_one)

    store_two = EventStore(tmp_path / "firewall_engine.db")

    engine_two = FirewallPolicyEngine(
        engine_one.policy_validator,
        manager,
        store_two,
    )

    barrier = Barrier(2)

    def attempt(engine, removal_id):
        barrier.wait()

        try:
            propose_removal(engine, removal_id=removal_id)
            return "SUCCESS"
        except (PermissionError, ValueError):
            return "REJECTED"

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [
            executor.submit(attempt, engine_one, "REMOVE-CONCURRENT-001"),
            executor.submit(attempt, engine_two, "REMOVE-CONCURRENT-002"),
        ]
        results = [future.result() for future in futures]

    assert results.count("SUCCESS") == 1
    assert results.count("REJECTED") == 1

    records = store_one.get_firewall_action_records()
    removal_proposals = [
        record for record in records
        if record["action"] == "REMOVE_BLOCK"
        and record["state"] == "PROPOSED"
    ]

    assert len(removal_proposals) == 1
