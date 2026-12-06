"""Permanent firewall execution-boundary regression tests."""

from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone

import pytest

from backend.app.core.firewall_execution_boundary import (
    FirewallBoundaryState,
    FirewallPolicyReference,
    FirewallBoundaryEvidence,
    FirewallExecutionBoundary,
    REQUIRED_CHECKS,
)

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
LIMIT = timedelta(seconds=60)

BOOT = "f9bd2873-1ded-4b5b-82cc-71390f19ad11"
OTHER_BOOT = "a9bd2873-1ded-4b5b-82cc-71390f19ad11"


def reference(**changes):
    values = {
        "component_id": "L1-PRIMARY-ACTIVE",
        "reference_id": "laboratory-firewall-policy",
        "executable_path": "/usr/sbin/nft",
        "executable_digest": "a" * 64,
        "configuration_path": "/laboratory/nftables.conf",
        "configuration_digest": "b" * 64,
        "expected_ruleset_digest": "c" * 64,
        "namespace": "vyurax-test",
        "namespace_inode": 10001,
        "boot_id": BOOT,
    }

    values.update(changes)

    return FirewallPolicyReference(**values)


def evidence(**changes):
    ref = reference()

    values = {
        "reference_fingerprint": ref.fingerprint,
        "component_id": ref.component_id,
        "observer_id": "laboratory-observer",
        "observed_at": NOW,
        "boot_id": BOOT,
        "executable_digest": ref.executable_digest,
        "configuration_digest": ref.configuration_digest,
        "ruleset_digest": ref.expected_ruleset_digest,
        "namespace": ref.namespace,
        "namespace_inode": ref.namespace_inode,
        "host_namespace_inode": 10000,
        **{name: True for name in REQUIRED_CHECKS},
    }

    values.update(changes)

    return FirewallBoundaryEvidence(**values)


def assess(item=None, ref=None, **changes):
    values = {
        "evaluated_at": NOW,
        "max_age": LIMIT,
    }

    values.update(changes)

    return FirewallExecutionBoundary.evaluate(
        reference() if ref is None else ref,
        evidence() if item is None else item,
        **values,
    )


def test_consistent_evidence_has_no_execution_authority():
    result = assess()

    assert result.state is FirewallBoundaryState.EVIDENCE_CONSISTENT
    assert result.reasons == ()
    assert result.execution_authorized is False
    assert result.firewall_modification_authorized is False
    assert result.enforcement_independently_verified is False
    assert result.evidence_independently_authenticated is False


@pytest.mark.parametrize("name", REQUIRED_CHECKS)
def test_failed_measurement_blocks(name):
    result = assess(evidence(**{name: False}))

    assert result.state is FirewallBoundaryState.BLOCKED
    assert result.execution_authorized is False


@pytest.mark.parametrize("name", REQUIRED_CHECKS)
def test_missing_measurement_is_indeterminate(name):
    result = assess(evidence(**{name: None}))

    assert result.state is FirewallBoundaryState.INDETERMINATE
    assert result.execution_authorized is False


@pytest.mark.parametrize(
    "field,value",
    [
        ("reference_fingerprint", "d" * 64),
        ("component_id", "L1-SECONDARY-ACTIVE"),
        ("boot_id", OTHER_BOOT),
        ("executable_digest", "d" * 64),
        ("configuration_digest", "d" * 64),
        ("ruleset_digest", "d" * 64),
        ("namespace", "another-laboratory"),
        ("namespace_inode", 99999),
        ("host_namespace_inode", 10001),
    ],
)
def test_identity_mismatch_blocks(field, value):
    result = assess(evidence(**{field: value}))

    assert result.state is FirewallBoundaryState.BLOCKED


@pytest.mark.parametrize(
    "field",
    [
        "executable_digest",
        "configuration_digest",
        "ruleset_digest",
        "namespace",
        "namespace_inode",
        "host_namespace_inode",
    ],
)
def test_missing_identity_is_indeterminate(field):
    result = assess(evidence(**{field: None}))

    assert result.state is FirewallBoundaryState.INDETERMINATE


def test_observed_host_namespace_collision():
    result = assess(evidence(
        namespace_inode=20000,
        host_namespace_inode=20000,
    ))

    assert result.state is FirewallBoundaryState.BLOCKED
    assert "HOST_NAMESPACE_COLLISION" in result.reasons


def test_failure_priority_over_missing_measurement():
    result = assess(evidence(
        laboratory_isolation_verified=False,
        ruleset_digest=None,
    ))

    assert result.state is FirewallBoundaryState.BLOCKED
    assert "LABORATORY_ISOLATION_VERIFIED_FAILED" in result.reasons
    assert "RULESET_MISSING" in result.reasons


@pytest.mark.parametrize(
    "age,expected",
    [
        (-1, FirewallBoundaryState.BLOCKED),
        (0, FirewallBoundaryState.EVIDENCE_CONSISTENT),
        (59, FirewallBoundaryState.EVIDENCE_CONSISTENT),
        (60, FirewallBoundaryState.EVIDENCE_CONSISTENT),
        (61, FirewallBoundaryState.BLOCKED),
    ],
)
def test_freshness_boundary(age, expected):
    result = assess(evidence(
        observed_at=NOW - timedelta(seconds=age)
    ))

    assert result.state is expected
    assert result.execution_authorized is False


@pytest.mark.parametrize(
    "field", ["component_id", "reference_id"]
)
@pytest.mark.parametrize(
    "value", [None, "", " ", " bad", True, 1, "x" * 257]
)
def test_invalid_reference_identity(field, value):
    with pytest.raises(ValueError):
        reference(**{field: value})


@pytest.mark.parametrize(
    "field", ["component_id", "observer_id"]
)
@pytest.mark.parametrize(
    "value", [None, "", " ", " bad", True, 1, "x" * 257]
)
def test_invalid_evidence_identity(field, value):
    with pytest.raises(ValueError):
        evidence(**{field: value})


@pytest.mark.parametrize(
    "field",
    [
        "executable_digest",
        "configuration_digest",
        "expected_ruleset_digest",
    ],
)
@pytest.mark.parametrize(
    "value",
    [None, True, "", "a" * 63, "a" * 65, "A" * 64, "g" * 64],
)
def test_invalid_reference_digest(field, value):
    with pytest.raises(ValueError):
        reference(**{field: value})


@pytest.mark.parametrize(
    "field",
    [
        "reference_fingerprint",
        "executable_digest",
        "configuration_digest",
        "ruleset_digest",
    ],
)
@pytest.mark.parametrize(
    "value", [True, "", "a" * 63, "A" * 64, "g" * 64]
)
def test_invalid_evidence_digest(field, value):
    with pytest.raises(ValueError):
        evidence(**{field: value})


@pytest.mark.parametrize(
    "field", ["executable_path", "configuration_path"]
)
@pytest.mark.parametrize(
    "value",
    [
        None, "relative", "/tmp/../file",
        "/tmp//file", "/", "//tmp/file", "/tmp/file\n",
    ],
)
def test_invalid_paths(field, value):
    with pytest.raises(ValueError):
        reference(**{field: value})


def test_executable_and_configuration_must_differ():
    with pytest.raises(ValueError):
        reference(configuration_path="/usr/sbin/nft")


@pytest.mark.parametrize(
    "value",
    [
        None, "", "default", "host", "root",
        "lo", "eth0", "bad/name", "bad name", "a" * 129,
    ],
)
def test_invalid_namespace_reference(value):
    with pytest.raises(ValueError):
        reference(namespace=value)


@pytest.mark.parametrize(
    "value", [True, False, 0, -1, "10001", 1.5]
)
def test_invalid_reference_inode(value):
    with pytest.raises(ValueError):
        reference(namespace_inode=value)


@pytest.mark.parametrize(
    "field", ["namespace_inode", "host_namespace_inode"]
)
@pytest.mark.parametrize(
    "value", [True, False, 0, -1, "10001", 1.5]
)
def test_invalid_evidence_inode(field, value):
    with pytest.raises(ValueError):
        evidence(**{field: value})


@pytest.mark.parametrize(
    "value",
    [
        None, True, "", "invalid", BOOT.upper(),
        "00000000-0000-0000-0000-000000000000",
    ],
)
def test_invalid_boot_reference(value):
    with pytest.raises(ValueError):
        reference(boot_id=value)


@pytest.mark.parametrize("name", REQUIRED_CHECKS)
@pytest.mark.parametrize("value", [0, 1, "true", [], {}])
def test_invalid_boolean_measurement(name, value):
    with pytest.raises(ValueError):
        evidence(**{name: value})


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
    "field,value",
    [
        ("component_id", "L1-SECONDARY-ACTIVE"),
        ("reference_id", "other-reference"),
        ("executable_path", "/another/executable"),
        ("executable_digest", "d" * 64),
        ("configuration_path", "/another/configuration"),
        ("configuration_digest", "d" * 64),
        ("expected_ruleset_digest", "d" * 64),
        ("namespace", "another-laboratory"),
        ("namespace_inode", 99999),
        ("boot_id", OTHER_BOOT),
    ],
)
def test_reference_fingerprint_binds_every_field(field, value):
    assert reference().fingerprint != reference(
        **{field: value}
    ).fingerprint


def test_policy_replacement_invalidates_old_evidence():
    updated = replace(
        reference(),
        expected_ruleset_digest="d" * 64,
    )

    assert assess(ref=updated).state is FirewallBoundaryState.BLOCKED


def test_deterministic_reference():
    assert reference().fingerprint == reference().fingerprint


def test_deterministic_assessment():
    assert assess() == assess()


def test_detached_payload():
    ref = reference()
    fingerprint = ref.fingerprint

    payload = ref.payload()
    payload["namespace"] = "changed"

    assert ref.fingerprint == fingerprint


def test_immutable_reference():
    ref = reference()

    with pytest.raises(FrozenInstanceError):
        ref.namespace = "changed"


def test_immutable_evidence():
    item = evidence()

    with pytest.raises(FrozenInstanceError):
        item.namespace_inode = 12345


def test_immutable_assessment():
    result = assess()

    with pytest.raises(FrozenInstanceError):
        result.state = FirewallBoundaryState.BLOCKED


def test_timezone_normalization():
    offset = timezone(timedelta(hours=5, minutes=30))

    result = assess(
        evidence(observed_at=NOW.astimezone(offset)),
        evaluated_at=NOW.astimezone(offset),
    )

    assert result.evaluated_at == NOW
    assert result.evaluated_at.tzinfo is timezone.utc


@pytest.mark.parametrize("value", [True, 1, {}, [], "invalid"])
def test_invalid_reference_type(value):
    with pytest.raises(ValueError):
        assess(ref=value)


@pytest.mark.parametrize("value", [True, 1, {}, [], "invalid"])
def test_invalid_evidence_type(value):
    with pytest.raises(ValueError):
        assess(item=value)


def test_assessment_preserves_identity():
    result = assess()

    assert result.reference_fingerprint == reference().fingerprint
    assert result.component_id == reference().component_id


def test_no_operational_methods():
    for name in (
        "execute", "apply", "apply_action", "remove_rule",
        "flush_rules", "modify_network", "authorize",
        "set_component_status",
    ):
        assert not hasattr(FirewallExecutionBoundary, name)
