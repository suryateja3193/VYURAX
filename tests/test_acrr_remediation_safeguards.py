"""Permanent ACRR safeguard and eligibility regression."""

from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone
from typing import get_type_hints

import pytest

from backend.app.core.component_manager import (
    ComponentRole,
    ComponentStatus,
    SecurityComponent,
)

from backend.app.models.acrr_models import (
    RemediationRecord,
    RemediationState,
    is_terminal_remediation_state,
)

from backend.app.models.health_models import (
    HealthObservation,
    HealthDomain,
    HealthState,
)

from backend.app.core.health_integration import (
    HealthIntegrationService,
)

from backend.app.core.aslfr_failure_evidence import (
    component_snapshot_fingerprint,
)

from backend.app.core.cadr_strategy_evidence import (
    StrategyRevisionSnapshot,
)

from backend.app.core.acrr_remediation_evidence import (
    RemediationOperationalEvidence,
    RemediationEligibilityService,
    RemediationEligibilityState,
    remediation_record_fingerprint,
    REQUIRED_ASSERTIONS,
)

from backend.app.core.acrr_remediation_safeguards import (
    RemediationPolicyReference,
    RemediationOwnershipObservation,
    RemediationSafeguardEvidence,
    RemediationSafeguardAssessment,
    RemediationSafeguardService,
    RemediationSafeguardState,
    REQUIRED_CHECKS,
)

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
AGE = timedelta(minutes=5)
OBSERVER = "laboratory-observer"

AUTHORITY_FIELDS = (
    "operational_evidence_authenticated",
    "durable_ownership_verified",
    "durable_revision_verified",
    "ownership_reserved",
    "remediation_authorized",
    "automatic_remediation_authorized",
    "reintegration_authorized",
    "trust_restoration_authorized",
    "component_mutation_authorized",
)


def make_policy():
    return RemediationPolicyReference(
        formation="primary",
        layer_id=1,
        policy_version="laboratory-policy-v1",
        configuration_digest="a" * 64,
        remediation_permitted=True,
        max_evidence_age=AGE,
    )


def make_ownership():
    return RemediationOwnershipObservation(
        formation="primary",
        layer_id=1,
        observed_at=NOW,
        remediation_owner_id="remediation-1",
        aslfr_conflict=False,
        cadr_conflict=False,
        other_acrr_conflict=False,
        inventory_complete=True,
        record_digest="b" * 64,
    )


def make_evidence():
    return RemediationSafeguardEvidence(
        eligibility_assessment_id="a" * 64,
        policy_id="b" * 64,
        revision_id="c" * 64,
        ownership_observation_id="d" * 64,
        observer_id=OBSERVER,
        observed_at=NOW,
        record_digest="e" * 64,
        **{name: True for name in REQUIRED_CHECKS},
    )


def make_case():
    formation_type = get_type_hints(
        SecurityComponent
    )["formation"]

    formation = formation_type("primary")

    component = SecurityComponent(
        component_id="L1-PRIMARY-TARGET",
        formation=formation,
        layer_id=1,
        function="perimeter-security",
        role=ComponentRole.STANDBY,
        status=ComponentStatus.FENCED,
        standby_for="L1-PRIMARY-ACTIVE",
        config_verified=False,
        component_generation=10,
    )

    active = SecurityComponent(
        component_id="L1-PRIMARY-ACTIVE",
        formation=formation,
        layer_id=1,
        function="perimeter-security",
        role=ComponentRole.ACTIVE,
        status=ComponentStatus.HEALTHY,
        standby_for=None,
        config_verified=True,
        component_generation=11,
    )

    policy = make_policy()

    state = getattr(RemediationState, "QUARANTINED", None)

    if state is None:
        state = next(
            value for value in RemediationState
            if not is_terminal_remediation_state(value)
        )

    record = RemediationRecord(
        remediation_id="remediation-1",
        recovery_id="recovery-1",
        component_id=component.component_id,
        active_component_id=active.component_id,
        formation="primary",
        layer_id=1,
        function=component.function,
        state=state,
        component_generation=10,
        active_component_generation=11,
        strategy_generation=3,
        policy_version=policy.policy_version,
        reason="Controlled laboratory remediation",
        created_at=NOW,
        updated_at=NOW,
        completed_at=None,
        failure_reason=None,
    )

    observations = tuple(
        HealthObservation(
            component_id=component.component_id,
            domain=domain,
            state=HealthState.DEGRADED,
            observer_id=OBSERVER,
            observed_at=NOW,
            evidence_digest="f" * 64,
        )
        for domain in HealthDomain
    )

    health = HealthIntegrationService.evaluate(
        observations,
        component_id=component.component_id,
        evaluated_at=NOW,
        max_age=AGE,
    )

    operational = RemediationOperationalEvidence(
        remediation_record_id=
            remediation_record_fingerprint(record),
        component_fingerprint=
            component_snapshot_fingerprint(component),
        active_component_fingerprint=
            component_snapshot_fingerprint(active),
        strategy_generation=3,
        configuration_digest=policy.configuration_digest,
        policy_reference_digest=policy.policy_id,
        health_assessment_id=health.assessment_id,
        observer_id=OBSERVER,
        observed_at=NOW,
        record_digest="c" * 64,
        **{name: True for name in REQUIRED_ASSERTIONS},
    )

    revision = StrategyRevisionSnapshot(
        formation="primary",
        layer_id=1,
        strategy_generation=3,
        active_strategy_id="laboratory-strategy",
        configuration_digest="d" * 64,
        updated_at=NOW,
    )

    ownership = make_ownership()

    eligibility = RemediationEligibilityService.assess(
        record, component, active, health, operational,
        expected_strategy_generation=3,
        expected_configuration_digest=
            policy.configuration_digest,
        expected_policy_reference_digest=
            policy.policy_id,
        expected_policy_version=policy.policy_version,
        expected_observer_id=OBSERVER,
        evaluated_at=NOW,
        max_age=AGE,
    )

    safeguard = RemediationSafeguardEvidence(
        eligibility_assessment_id=eligibility.assessment_id,
        policy_id=policy.policy_id,
        revision_id=revision.revision_id,
        ownership_observation_id=ownership.observation_id,
        observer_id=OBSERVER,
        observed_at=NOW,
        record_digest="e" * 64,
        **{name: True for name in REQUIRED_CHECKS},
    )

    return (
        record, component, active, health,
        operational, policy, revision, ownership,
        safeguard,
    )


def assess(case, *, at=NOW, age=AGE):
    return RemediationSafeguardService.assess(
        *case,
        expected_observer_id=OBSERVER,
        evaluated_at=at,
        max_age=age,
    )


def test_consistent_complete_case():
    result = assess(make_case())

    assert (
        result.state
        is RemediationSafeguardState.EVIDENCE_CONSISTENT
    )

    assert result.evidence_valid_until == NOW + AGE
    assert not result.reasons

    for field in AUTHORITY_FIELDS:
        assert getattr(result, field) is False


@pytest.mark.parametrize("index", [3, 4, 7, 8])
def test_missing_evidence_not_authoritative(index):
    case = list(make_case())
    case[index] = None

    result = assess(case)

    assert (
        result.state
        is not RemediationSafeguardState.EVIDENCE_CONSISTENT
    )

    assert result.remediation_authorized is False


@pytest.mark.parametrize("field", REQUIRED_CHECKS)
def test_false_safeguard_assertion_blocks(field):
    case = list(make_case())

    case[8] = replace(
        case[8],
        **{field: False},
    )

    result = assess(case)

    assert result.state is RemediationSafeguardState.BLOCKED
    assert field.upper() + "_FALSE" in result.reasons


@pytest.mark.parametrize("field", REQUIRED_CHECKS)
def test_unknown_safeguard_assertion_indeterminate(field):
    case = list(make_case())

    case[8] = replace(
        case[8],
        **{field: None},
    )

    result = assess(case)

    assert (
        result.state
        is RemediationSafeguardState.INDETERMINATE
    )

    assert field.upper() + "_UNKNOWN" in result.reasons


@pytest.mark.parametrize(
    "field",
    ["aslfr_conflict", "cadr_conflict", "other_acrr_conflict"],
)
def test_conflicting_operation_blocks(field):
    case = list(make_case())

    ownership = replace(
        case[7],
        **{field: True},
    )

    case[7] = ownership

    case[8] = replace(
        case[8],
        ownership_observation_id=ownership.observation_id,
    )

    result = assess(case)

    assert result.state is RemediationSafeguardState.BLOCKED
    assert field.upper() in result.reasons


@pytest.mark.parametrize(
    "field",
    ["aslfr_conflict", "cadr_conflict", "other_acrr_conflict"],
)
def test_unknown_conflict_indeterminate(field):
    case = list(make_case())

    ownership = replace(
        case[7],
        **{field: None},
    )

    case[7] = ownership

    case[8] = replace(
        case[8],
        ownership_observation_id=ownership.observation_id,
    )

    result = assess(case)

    assert (
        result.state
        is RemediationSafeguardState.INDETERMINATE
    )


def test_incorrect_remediation_owner_blocks():
    case = list(make_case())

    case[7] = replace(
        case[7],
        remediation_owner_id="different-remediation",
    )

    case[8] = replace(
        case[8],
        ownership_observation_id=case[7].observation_id,
    )

    result = assess(case)

    assert result.state is RemediationSafeguardState.BLOCKED
    assert "REMEDIATION_OWNER_MISMATCH" in result.reasons


def test_unknown_owner_indeterminate():
    case = list(make_case())

    case[7] = replace(
        case[7],
        remediation_owner_id=None,
    )

    case[8] = replace(
        case[8],
        ownership_observation_id=case[7].observation_id,
    )

    result = assess(case)

    assert (
        result.state
        is RemediationSafeguardState.INDETERMINATE
    )


def test_policy_denial_blocks():
    case = list(make_case())

    case[5] = replace(
        case[5],
        remediation_permitted=False,
    )

    result = assess(case)

    assert result.state is RemediationSafeguardState.BLOCKED
    assert "POLICY_PROHIBITS_REMEDIATION" in result.reasons


def test_stale_ownership_blocks():
    case = list(make_case())

    case[7] = replace(
        case[7],
        observed_at=NOW - AGE - timedelta(microseconds=1),
    )

    case[8] = replace(
        case[8],
        ownership_observation_id=case[7].observation_id,
    )

    result = assess(case)

    assert result.state is RemediationSafeguardState.BLOCKED
    assert "STALE_OWNERSHIP_OBSERVATION" in result.reasons


def test_future_ownership_blocks():
    case = list(make_case())

    case[7] = replace(
        case[7],
        observed_at=NOW + timedelta(seconds=1),
    )

    result = assess(case)

    assert result.state is RemediationSafeguardState.BLOCKED
    assert "FUTURE_OWNERSHIP_OBSERVATION" in result.reasons


@pytest.mark.parametrize(
    "field",
    [
        "eligibility_assessment_id",
        "policy_id",
        "revision_id",
        "ownership_observation_id",
    ],
)
def test_binding_mismatch_blocks(field):
    case = list(make_case())

    case[8] = replace(
        case[8],
        **{field: "0" * 64},
    )

    assert (
        assess(case).state
        is RemediationSafeguardState.BLOCKED
    )


@pytest.mark.parametrize("field", REQUIRED_ASSERTIONS)
def test_eligibility_false_assertions_block(field):
    case = make_case()

    record, component, active, health, evidence, policy = case[:6]

    result = RemediationEligibilityService.assess(
        record,
        component,
        active,
        health,
        replace(evidence, **{field: False}),
        expected_strategy_generation=3,
        expected_configuration_digest=
            policy.configuration_digest,
        expected_policy_reference_digest=policy.policy_id,
        expected_policy_version=policy.policy_version,
        expected_observer_id=OBSERVER,
        evaluated_at=NOW,
        max_age=AGE,
    )

    assert result.state is RemediationEligibilityState.BLOCKED
    assert field.upper() + "_FALSE" in result.reasons
    assert result.remediation_authorized is False


@pytest.mark.parametrize("field", REQUIRED_ASSERTIONS)
def test_eligibility_unknown_assertions_indeterminate(field):
    case = make_case()

    record, component, active, health, evidence, policy = case[:6]

    result = RemediationEligibilityService.assess(
        record,
        component,
        active,
        health,
        replace(evidence, **{field: None}),
        expected_strategy_generation=3,
        expected_configuration_digest=
            policy.configuration_digest,
        expected_policy_reference_digest=policy.policy_id,
        expected_policy_version=policy.policy_version,
        expected_observer_id=OBSERVER,
        evaluated_at=NOW,
        max_age=AGE,
    )

    assert (
        result.state
        is RemediationEligibilityState.INDETERMINATE
    )

    assert result.remediation_authorized is False


@pytest.mark.parametrize("field", REQUIRED_CHECKS)
@pytest.mark.parametrize(
    "invalid", [0, 1, "", "true", [], {}]
)
def test_invalid_safeguard_assertions(field, invalid):
    with pytest.raises(TypeError):
        replace(
            make_evidence(),
            **{field: invalid},
        )


@pytest.mark.parametrize(
    "field",
    [
        "eligibility_assessment_id",
        "policy_id",
        "revision_id",
        "ownership_observation_id",
        "record_digest",
    ],
)
@pytest.mark.parametrize(
    "invalid", ["", "A" * 64, "g" * 64, None, 1]
)
def test_invalid_safeguard_digest(field, invalid):
    with pytest.raises((ValueError, TypeError)):
        replace(
            make_evidence(),
            **{field: invalid},
        )


@pytest.mark.parametrize(
    "field",
    [
        "aslfr_conflict",
        "cadr_conflict",
        "other_acrr_conflict",
        "inventory_complete",
    ],
)
@pytest.mark.parametrize(
    "invalid", [0, 1, "true", [], {}]
)
def test_invalid_ownership_assertion(field, invalid):
    with pytest.raises(TypeError):
        replace(
            make_ownership(),
            **{field: invalid},
        )


@pytest.mark.parametrize(
    "value",
    [0, 1, None, "true", [], {}],
)
def test_invalid_policy_permission(value):
    with pytest.raises(TypeError):
        replace(
            make_policy(),
            remediation_permitted=value,
        )


@pytest.mark.parametrize(
    "value",
    [
        timedelta(0),
        timedelta(seconds=-1),
        AGE + timedelta(microseconds=1),
        None,
        1,
        True,
    ],
)
def test_invalid_policy_age(value):
    with pytest.raises(ValueError):
        replace(
            make_policy(),
            max_evidence_age=value,
        )


@pytest.mark.parametrize(
    "value", [0, 2, 8, -1, True, None]
)
def test_non_layer_one_policy_rejected(value):
    with pytest.raises((TypeError, ValueError)):
        replace(make_policy(), layer_id=value)


@pytest.mark.parametrize(
    "value", ["", "PRIMARY", "other", None, 1]
)
def test_invalid_policy_formation(value):
    with pytest.raises(ValueError):
        replace(make_policy(), formation=value)


@pytest.mark.parametrize(
    "field", REQUIRED_CHECKS
)
def test_safeguard_assertion_identity_binding(field):
    evidence = make_evidence()

    assert replace(
        evidence, **{field: False}
    ).evidence_id != evidence.evidence_id

    assert replace(
        evidence, **{field: None}
    ).evidence_id != evidence.evidence_id


@pytest.mark.parametrize(
    "state", tuple(RemediationSafeguardState)
)
@pytest.mark.parametrize("field", AUTHORITY_FIELDS)
def test_assessment_never_grants_authority(state, field):
    result = RemediationSafeguardAssessment(
        state=state,
        eligibility_assessment_id="a" * 64,
        policy_id="b" * 64,
        revision_id="c" * 64,
        ownership_observation_id="d" * 64,
        evidence_id="e" * 64,
        evaluated_at=NOW,
        evidence_valid_until=None,
        reasons=(),
    )

    assert getattr(result, field) is False


def test_policy_fingerprint_deterministic():
    assert make_policy().policy_id == make_policy().policy_id


def test_policy_denial_changes_identity():
    original = make_policy()

    assert replace(
        original,
        remediation_permitted=False,
    ).policy_id != original.policy_id


def test_ownership_fingerprint_deterministic():
    assert (
        make_ownership().observation_id
        == make_ownership().observation_id
    )


def test_evidence_fingerprint_deterministic():
    assert make_evidence().evidence_id == make_evidence().evidence_id


def test_ownership_is_immutable():
    value = make_ownership()

    with pytest.raises(FrozenInstanceError):
        value.aslfr_conflict = True


def test_policy_is_immutable():
    value = make_policy()

    with pytest.raises(FrozenInstanceError):
        value.remediation_permitted = False


def test_evidence_is_immutable():
    value = make_evidence()

    with pytest.raises(FrozenInstanceError):
        value.observer_id = "different-observer"
