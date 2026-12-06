"""Permanent firewall observation integration tests."""

from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone

import pytest

from backend.app.models.health_models import (
    HealthObservation,
    HealthDomain,
    HealthState,
)

from backend.app.core.firewall_execution_boundary import (
    FirewallPolicyReference,
    FirewallBoundaryEvidence,
    REQUIRED_CHECKS,
)

from backend.app.core.firewall_action_lifecycle import (
    ActionStage,
    FirewallActionReference,
    FirewallActionEvidence,
    FirewallLifecycleState,
    LIFECYCLE_CHECKS,
)

from backend.app.core.firewall_observation_integration import (
    FirewallObservationIntegration,
    FirewallObservationState,
)

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
LIMIT = timedelta(seconds=60)

BOOT = "f9bd2873-1ded-4b5b-82cc-71390f19ad11"

POLICY = FirewallPolicyReference(
    component_id="L1-PRIMARY-ACTIVE",
    reference_id="laboratory-policy",
    executable_path="/usr/sbin/nft",
    executable_digest="a" * 64,
    configuration_path="/laboratory/nftables.conf",
    configuration_digest="b" * 64,
    expected_ruleset_digest="c" * 64,
    namespace="vyurax-test",
    namespace_inode=10001,
    boot_id=BOOT,
)

ACTION = FirewallActionReference(
    policy_fingerprint=POLICY.fingerprint,
    component_id=POLICY.component_id,
    action_id="laboratory-action",
    action_payload_digest="d" * 64,
    namespace_inode=POLICY.namespace_inode,
    boot_id=BOOT,
)

STAGES = [
    (
        ActionStage.PROPOSED,
        (False, False, False),
        FirewallLifecycleState.PROPOSAL_OBSERVED,
    ),
    (
        ActionStage.APPROVED,
        (True, False, False),
        FirewallLifecycleState.APPROVAL_OBSERVED,
    ),
    (
        ActionStage.APPLIED,
        (True, True, False),
        FirewallLifecycleState.APPLICATION_OBSERVED,
    ),
    (
        ActionStage.REMOVED,
        (True, True, True),
        FirewallLifecycleState.REMOVAL_OBSERVED,
    ),
]


def boundary(**changes):
    values = {
        "reference_fingerprint": POLICY.fingerprint,
        "component_id": POLICY.component_id,
        "observer_id": "laboratory-observer",
        "observed_at": NOW,
        "boot_id": BOOT,
        "executable_digest": POLICY.executable_digest,
        "configuration_digest": POLICY.configuration_digest,
        "ruleset_digest": POLICY.expected_ruleset_digest,
        "namespace": POLICY.namespace,
        "namespace_inode": POLICY.namespace_inode,
        "host_namespace_inode": 10000,
        **{name: True for name in REQUIRED_CHECKS},
    }

    values.update(changes)
    return FirewallBoundaryEvidence(**values)


def action(**changes):
    values = {
        "action_reference_fingerprint": ACTION.fingerprint,
        "policy_fingerprint": POLICY.fingerprint,
        "component_id": POLICY.component_id,
        "action_id": ACTION.action_id,
        "observer_id": "laboratory-observer",
        "boot_id": BOOT,
        "observed_at": NOW,
        "action_payload_digest": ACTION.action_payload_digest,
        "namespace_inode": POLICY.namespace_inode,
        "host_namespace_inode": 10000,
        "stage": ActionStage.APPLIED,
        "audit_record_digest": "e" * 64,
        "approval_verified": True,
        "application_verified": True,
        "removal_verified": False,
        **{name: True for name in LIFECYCLE_CHECKS},
    }

    values.update(changes)
    return FirewallActionEvidence(**values)


def observation(**changes):
    values = {
        "component_id": POLICY.component_id,
        "observer_id": "laboratory-observer",
        "domain": HealthDomain.FIREWALL,
        "state": HealthState.HEALTHY,
        "observed_at": NOW,
        "evidence_digest": "f" * 64,
    }

    values.update(changes)
    return HealthObservation(**values)


def assess(**changes):
    values = {
        "policy": POLICY,
        "boundary_evidence": boundary(),
        "action_reference": ACTION,
        "action_evidence": action(),
        "health_observation": observation(),
        "evaluated_at": NOW,
        "max_age": LIMIT,
    }

    values.update(changes)
    return FirewallObservationIntegration.evaluate(**values)


def assert_no_authority(result):
    assert result.execution_authorized is False
    assert result.firewall_modification_authorized is False
    assert result.automatic_recovery_authorized is False
    assert result.enforcement_independently_verified is False
    assert result.audit_independently_authenticated is False
    assert result.operational_evidence_authenticated is False


@pytest.mark.parametrize("stage,flags,lifecycle", STAGES)
@pytest.mark.parametrize(
    "health,expected",
    [
        (
            HealthState.HEALTHY,
            FirewallObservationState.OBSERVATION_CONSISTENT,
        ),
        (
            HealthState.DEGRADED,
            FirewallObservationState.FIREWALL_UNHEALTHY,
        ),
        (
            HealthState.UNAVAILABLE,
            FirewallObservationState.FIREWALL_UNHEALTHY,
        ),
        (
            HealthState.INDETERMINATE,
            FirewallObservationState.INDETERMINATE,
        ),
    ],
)
def test_lifecycle_health_matrix(
    stage, flags, lifecycle, health, expected
):
    result = assess(
        action_evidence=action(
            stage=stage,
            approval_verified=flags[0],
            application_verified=flags[1],
            removal_verified=flags[2],
        ),
        health_observation=observation(state=health),
    )

    assert result.state is expected
    assert result.lifecycle_state is lifecycle
    assert_no_authority(result)


@pytest.mark.parametrize("name", REQUIRED_CHECKS)
@pytest.mark.parametrize(
    "value,expected",
    [
        (False, FirewallObservationState.BLOCKED),
        (None, FirewallObservationState.INDETERMINATE),
    ],
)
def test_boundary_propagation(name, value, expected):
    result = assess(
        boundary_evidence=boundary(**{name: value})
    )

    assert result.state is expected
    assert_no_authority(result)


@pytest.mark.parametrize("name", LIFECYCLE_CHECKS)
@pytest.mark.parametrize(
    "value,expected",
    [
        (False, FirewallObservationState.BLOCKED),
        (None, FirewallObservationState.INDETERMINATE),
    ],
)
def test_lifecycle_propagation(name, value, expected):
    result = assess(
        action_evidence=action(**{name: value})
    )

    assert result.state is expected
    assert_no_authority(result)


@pytest.mark.parametrize(
    "domain",
    [HealthDomain.SURICATA, HealthDomain.CONFIGURATION],
)
def test_incorrect_health_domain(domain):
    result = assess(
        health_observation=observation(domain=domain)
    )

    assert result.state is FirewallObservationState.BLOCKED


def test_component_mismatch():
    result = assess(
        health_observation=observation(
            component_id="L1-SECONDARY-ACTIVE"
        )
    )

    assert result.state is FirewallObservationState.BLOCKED


def test_observer_mismatch():
    result = assess(
        health_observation=observation(
            observer_id="another-observer"
        )
    )

    assert result.state is FirewallObservationState.BLOCKED
    assert "BOUNDARY_OBSERVER_MISMATCH" in result.reasons
    assert "ACTION_OBSERVER_MISMATCH" in result.reasons


def test_action_observer_mismatch():
    result = assess(
        action_evidence=action(observer_id="another-observer")
    )

    assert result.state is FirewallObservationState.BLOCKED


def test_boundary_observer_mismatch():
    result = assess(
        boundary_evidence=boundary(
            observer_id="another-observer"
        )
    )

    assert result.state is FirewallObservationState.BLOCKED


@pytest.mark.parametrize(
    "age,expected",
    [
        (-1, FirewallObservationState.BLOCKED),
        (0, FirewallObservationState.OBSERVATION_CONSISTENT),
        (59, FirewallObservationState.OBSERVATION_CONSISTENT),
        (60, FirewallObservationState.OBSERVATION_CONSISTENT),
        (61, FirewallObservationState.BLOCKED),
    ],
)
def test_observation_freshness(age, expected):
    result = assess(
        health_observation=observation(
            observed_at=NOW - timedelta(seconds=age)
        )
    )

    assert result.state is expected
    assert_no_authority(result)


@pytest.mark.parametrize(
    "name",
    ["boundary_evidence", "action_evidence"],
)
@pytest.mark.parametrize("age", [-1, 61])
def test_stale_or_future_lifecycle_evidence(name, age):
    factory = boundary if name == "boundary_evidence" else action

    result = assess(**{
        name: factory(
            observed_at=NOW - timedelta(seconds=age)
        )
    })

    assert result.state is FirewallObservationState.BLOCKED


def test_missing_health_observation():
    result = assess(health_observation=None)

    assert result.state is FirewallObservationState.INDETERMINATE
    assert result.observation_id is None
    assert_no_authority(result)


def test_failed_action():
    result = assess(
        action_evidence=action(stage=ActionStage.FAILED)
    )

    assert result.state is FirewallObservationState.BLOCKED
    assert_no_authority(result)


def test_contradictory_action():
    result = assess(
        action_evidence=action(approval_verified=False)
    )

    assert result.state is FirewallObservationState.BLOCKED


def test_missing_audit_digest():
    result = assess(
        action_evidence=action(audit_record_digest=None)
    )

    assert result.state is FirewallObservationState.INDETERMINATE


def test_failure_priority_over_missing_health():
    result = assess(
        boundary_evidence=boundary(
            laboratory_isolation_verified=False
        ),
        health_observation=None,
    )

    assert result.state is FirewallObservationState.BLOCKED


def test_unknown_boundary_and_unhealthy_firewall():
    result = assess(
        boundary_evidence=boundary(
            ruleset_provenance_verified=None
        ),
        health_observation=observation(
            state=HealthState.UNAVAILABLE
        ),
    )

    assert result.state is FirewallObservationState.INDETERMINATE
    assert "FIREWALL_UNAVAILABLE" in result.reasons
    assert_no_authority(result)


def test_policy_replacement_invalidates_old_evidence():
    updated = replace(
        POLICY, expected_ruleset_digest="f" * 64
    )

    result = assess(policy=updated)

    assert result.state is FirewallObservationState.BLOCKED


def test_action_replacement_invalidates_old_evidence():
    updated = replace(
        ACTION, action_payload_digest="f" * 64
    )

    result = assess(action_reference=updated)

    assert result.state is FirewallObservationState.BLOCKED


def test_host_namespace_collision():
    result = assess(
        action_evidence=action(
            host_namespace_inode=POLICY.namespace_inode
        )
    )

    assert result.state is FirewallObservationState.BLOCKED


@pytest.mark.parametrize(
    "value", [True, False, 1, "invalid", [], {}]
)
def test_invalid_health_observation(value):
    with pytest.raises(ValueError):
        assess(health_observation=value)


@pytest.mark.parametrize(
    "value", [None, True, 60, timedelta(0), timedelta(seconds=-1)]
)
def test_invalid_freshness_threshold(value):
    with pytest.raises(ValueError):
        assess(max_age=value)


@pytest.mark.parametrize(
    "value", [None, True, "now", datetime(2026, 1, 1)]
)
def test_invalid_evaluation_timestamp(value):
    with pytest.raises(ValueError):
        assess(evaluated_at=value)


@pytest.mark.parametrize(
    "field",
    [
        "policy",
        "boundary_evidence",
        "action_reference",
        "action_evidence",
    ],
)
@pytest.mark.parametrize(
    "value", [None, True, {}, [], "invalid"]
)
def test_invalid_integration_input(field, value):
    with pytest.raises(ValueError):
        assess(**{field: value})


def test_assessment_preserves_identity():
    item = observation()
    result = assess(health_observation=item)

    assert result.policy_fingerprint == POLICY.fingerprint
    assert result.action_reference_fingerprint == ACTION.fingerprint
    assert result.component_id == POLICY.component_id
    assert result.action_id == ACTION.action_id
    assert result.observation_id == item.observation_id


def test_timezone_normalization():
    offset = timezone(timedelta(hours=5, minutes=30))

    result = assess(
        evaluated_at=NOW.astimezone(offset)
    )

    assert result.evaluated_at == NOW
    assert result.evaluated_at.tzinfo is timezone.utc


def test_immutable_assessment():
    result = assess()

    with pytest.raises(FrozenInstanceError):
        result.state = FirewallObservationState.BLOCKED


def test_deterministic_assessment():
    assert assess() == assess()


def test_no_operational_methods():
    for name in (
        "execute", "apply", "apply_action", "remove_rule",
        "modify_firewall", "modify_network", "recover",
        "authorize", "set_component_status",
    ):
        assert not hasattr(FirewallObservationIntegration, name)
