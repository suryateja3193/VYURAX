"""Permanent firewall action lifecycle regression tests."""

from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone
from itertools import product

import pytest

from backend.app.core.firewall_execution_boundary import (
    FirewallPolicyReference,
    FirewallBoundaryEvidence,
    REQUIRED_CHECKS,
)

from backend.app.core.firewall_action_lifecycle import (
    ActionStage,
    FirewallLifecycleState,
    FirewallActionReference,
    FirewallActionEvidence,
    FirewallActionLifecycleEvaluator,
    LIFECYCLE_CHECKS,
)

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
LIMIT = timedelta(seconds=60)

BOOT = "f9bd2873-1ded-4b5b-82cc-71390f19ad11"
OTHER_BOOT = "a9bd2873-1ded-4b5b-82cc-71390f19ad11"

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


def reference(**changes):
    values = {
        "policy_fingerprint": POLICY.fingerprint,
        "component_id": POLICY.component_id,
        "action_id": "laboratory-action",
        "action_payload_digest": "d" * 64,
        "namespace_inode": POLICY.namespace_inode,
        "boot_id": BOOT,
    }

    values.update(changes)
    return FirewallActionReference(**values)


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


def evidence(**changes):
    ref = reference()

    values = {
        "action_reference_fingerprint": ref.fingerprint,
        "policy_fingerprint": POLICY.fingerprint,
        "component_id": POLICY.component_id,
        "action_id": ref.action_id,
        "observer_id": "laboratory-observer",
        "boot_id": BOOT,
        "observed_at": NOW,
        "action_payload_digest": ref.action_payload_digest,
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


def assess(**changes):
    values = {
        "policy": POLICY,
        "boundary_evidence": boundary(),
        "action_reference": reference(),
        "action_evidence": evidence(),
        "evaluated_at": NOW,
        "max_age": LIMIT,
    }

    values.update(changes)

    return FirewallActionLifecycleEvaluator.evaluate(**values)


def assert_no_authority(result):
    assert result.execution_authorized is False
    assert result.firewall_modification_authorized is False
    assert result.automatic_recovery_authorized is False
    assert result.audit_independently_authenticated is False
    assert result.enforcement_independently_verified is False


@pytest.mark.parametrize("stage,expected,state", STAGES)
@pytest.mark.parametrize(
    "measurements",
    list(product((True, False, None), repeat=3)),
)
def test_complete_lifecycle_measurement_matrix(
    stage, expected, state, measurements
):
    item = evidence(
        stage=stage,
        approval_verified=measurements[0],
        application_verified=measurements[1],
        removal_verified=measurements[2],
    )

    result = assess(action_evidence=item)

    if any(
        actual is not None and actual is not wanted
        for actual, wanted in zip(measurements, expected)
    ):
        assert result.state is FirewallLifecycleState.BLOCKED

    elif None in measurements:
        assert result.state is FirewallLifecycleState.INDETERMINATE

    else:
        assert result.state is state

    assert_no_authority(result)


@pytest.mark.parametrize("name", LIFECYCLE_CHECKS)
@pytest.mark.parametrize(
    "value,state",
    [
        (False, FirewallLifecycleState.BLOCKED),
        (None, FirewallLifecycleState.INDETERMINATE),
    ],
)
def test_isolation_and_audit_requirements(name, value, state):
    result = assess(
        action_evidence=evidence(**{name: value})
    )

    assert result.state is state
    assert_no_authority(result)


@pytest.mark.parametrize("name", REQUIRED_CHECKS)
@pytest.mark.parametrize(
    "value,state",
    [
        (False, FirewallLifecycleState.BLOCKED),
        (None, FirewallLifecycleState.INDETERMINATE),
    ],
)
def test_boundary_failure_propagation(name, value, state):
    result = assess(
        boundary_evidence=boundary(**{name: value})
    )

    assert result.state is state
    assert_no_authority(result)


@pytest.mark.parametrize(
    "field,value",
    [
        ("action_reference_fingerprint", "f" * 64),
        ("policy_fingerprint", "f" * 64),
        ("component_id", "L1-SECONDARY-ACTIVE"),
        ("action_id", "another-action"),
        ("observer_id", "another-observer"),
        ("action_payload_digest", "f" * 64),
        ("boot_id", OTHER_BOOT),
        ("namespace_inode", 99999),
        ("host_namespace_inode", 99999),
        ("host_namespace_inode", 10001),
    ],
)
def test_evidence_identity_mismatch(field, value):
    result = assess(
        action_evidence=evidence(**{field: value})
    )

    assert result.state is FirewallLifecycleState.BLOCKED
    assert_no_authority(result)


@pytest.mark.parametrize(
    "field,value",
    [
        ("policy_fingerprint", "f" * 64),
        ("component_id", "L1-SECONDARY-ACTIVE"),
        ("action_id", "other-action"),
        ("action_payload_digest", "f" * 64),
        ("namespace_inode", 99999),
        ("boot_id", OTHER_BOOT),
    ],
)
def test_reference_replacement_blocks_old_evidence(field, value):
    result = assess(
        action_reference=reference(**{field: value})
    )

    assert result.state is FirewallLifecycleState.BLOCKED


@pytest.mark.parametrize(
    "field",
    [
        "action_payload_digest",
        "namespace_inode",
        "host_namespace_inode",
        "audit_record_digest",
        "stage",
    ],
)
def test_missing_required_evidence(field):
    result = assess(
        action_evidence=evidence(**{field: None})
    )

    assert result.state is FirewallLifecycleState.INDETERMINATE


@pytest.mark.parametrize(
    "age,state",
    [
        (-1, FirewallLifecycleState.BLOCKED),
        (0, FirewallLifecycleState.APPLICATION_OBSERVED),
        (59, FirewallLifecycleState.APPLICATION_OBSERVED),
        (60, FirewallLifecycleState.APPLICATION_OBSERVED),
        (61, FirewallLifecycleState.BLOCKED),
    ],
)
def test_action_freshness(age, state):
    result = assess(
        action_evidence=evidence(
            observed_at=NOW - timedelta(seconds=age)
        )
    )

    assert result.state is state
    assert_no_authority(result)


def test_stale_boundary_blocks_action():
    result = assess(
        boundary_evidence=boundary(
            observed_at=NOW - timedelta(seconds=61)
        )
    )

    assert result.state is FirewallLifecycleState.BLOCKED


def test_failed_action():
    result = assess(
        action_evidence=evidence(stage=ActionStage.FAILED)
    )

    assert result.state is FirewallLifecycleState.BLOCKED


def test_failure_priority_over_missing_evidence():
    result = assess(
        action_evidence=evidence(
            laboratory_isolation_verified=False,
            audit_record_digest=None,
        )
    )

    assert result.state is FirewallLifecycleState.BLOCKED
    assert "AUDIT_RECORD_DIGEST_MISSING" in result.reasons


@pytest.mark.parametrize(
    "field",
    [
        *LIFECYCLE_CHECKS,
        "approval_verified",
        "application_verified",
        "removal_verified",
    ],
)
@pytest.mark.parametrize("value", [0, 1, "true", [], {}])
def test_invalid_boolean_measurements(field, value):
    with pytest.raises(ValueError):
        evidence(**{field: value})


@pytest.mark.parametrize(
    "field",
    ["namespace_inode", "host_namespace_inode"],
)
@pytest.mark.parametrize(
    "value", [True, False, 0, -1, "10001", 1.5]
)
def test_invalid_namespace_identity(field, value):
    with pytest.raises(ValueError):
        evidence(**{field: value})


@pytest.mark.parametrize(
    "field",
    [
        "action_reference_fingerprint",
        "policy_fingerprint",
        "action_payload_digest",
        "audit_record_digest",
    ],
)
@pytest.mark.parametrize(
    "value", [True, "", "a" * 63, "A" * 64, "g" * 64]
)
def test_invalid_evidence_digest(field, value):
    with pytest.raises(ValueError):
        evidence(**{field: value})


@pytest.mark.parametrize(
    "field",
    ["policy_fingerprint", "action_payload_digest"],
)
@pytest.mark.parametrize(
    "value", [None, True, "", "a" * 63, "A" * 64, "g" * 64]
)
def test_invalid_reference_digest(field, value):
    with pytest.raises(ValueError):
        reference(**{field: value})


@pytest.mark.parametrize(
    "field", ["component_id", "action_id"]
)
@pytest.mark.parametrize(
    "value", [None, "", " ", " bad", True, 1, "x" * 257]
)
def test_invalid_reference_identity(field, value):
    with pytest.raises(ValueError):
        reference(**{field: value})


@pytest.mark.parametrize(
    "value", ["APPLIED", True, 1, [], {}]
)
def test_invalid_stage(value):
    with pytest.raises(ValueError):
        evidence(stage=value)


@pytest.mark.parametrize(
    "value", [None, True, "now", datetime(2026, 1, 1)]
)
def test_invalid_observation_time(value):
    with pytest.raises(ValueError):
        evidence(observed_at=value)


@pytest.mark.parametrize(
    "value", [None, True, "now", datetime(2026, 1, 1)]
)
def test_invalid_evaluation_time(value):
    with pytest.raises(ValueError):
        assess(evaluated_at=value)


@pytest.mark.parametrize(
    "value", [None, True, 60, timedelta(0), timedelta(seconds=-1)]
)
def test_invalid_freshness_threshold(value):
    with pytest.raises(ValueError):
        assess(max_age=value)


@pytest.mark.parametrize(
    "field",
    [
        "policy",
        "boundary_evidence",
        "action_reference",
        "action_evidence",
    ],
)
@pytest.mark.parametrize("value", [None, True, {}, [], "invalid"])
def test_invalid_assessment_input(field, value):
    with pytest.raises(ValueError):
        assess(**{field: value})


def test_immutable_reference():
    item = reference()

    with pytest.raises(FrozenInstanceError):
        item.action_id = "changed"


def test_immutable_evidence():
    item = evidence()

    with pytest.raises(FrozenInstanceError):
        item.stage = ActionStage.REMOVED


def test_immutable_assessment():
    item = assess()

    with pytest.raises(FrozenInstanceError):
        item.state = FirewallLifecycleState.BLOCKED


def test_reference_payload_is_detached():
    item = reference()
    before = item.fingerprint

    payload = item.payload()
    payload["action_id"] = "changed"

    assert item.fingerprint == before


def test_deterministic_reference():
    assert reference().fingerprint == reference().fingerprint


def test_deterministic_assessment():
    assert assess() == assess()


def test_timezone_normalization():
    offset = timezone(timedelta(hours=5, minutes=30))

    result = assess(
        action_evidence=evidence(
            observed_at=NOW.astimezone(offset)
        ),
        evaluated_at=NOW.astimezone(offset),
    )

    assert result.evaluated_at == NOW
    assert result.evaluated_at.tzinfo is timezone.utc


def test_assessment_identity():
    result = assess()

    assert result.action_reference_fingerprint == reference().fingerprint
    assert result.action_id == reference().action_id
    assert result.policy_fingerprint == POLICY.fingerprint
    assert result.component_id == POLICY.component_id


def test_no_operational_methods():
    for name in (
        "execute", "apply", "approve", "remove",
        "apply_action", "modify_firewall", "modify_network",
        "recover", "authorize", "set_component_status",
    ):
        assert not hasattr(FirewallActionLifecycleEvaluator, name)
