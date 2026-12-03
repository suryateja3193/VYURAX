from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone

import pytest

from backend.app.models.acrr_models import (
    ALLOWED_REMEDIATION_TRANSITIONS,
    ApprovalDecision,
    RemediationRecord,
    RemediationState,
    ReintegrationApproval,
    TrustVerificationResult,
    VerificationOutcome,
    VerificationType,
    is_terminal_remediation_state,
    validate_remediation_transition,
)


NOW = datetime(2026, 12, 3, 12, 0, tzinfo=timezone.utc)
EXPIRES = NOW + timedelta(minutes=10)
S = RemediationState


NORMAL_SEQUENCE = (
    S.PREPARED,
    S.QUARANTINED,
    S.EVIDENCE_PRESERVED,
    S.REMEDIATING,
    S.VERIFYING,
    S.AWAITING_APPROVAL,
    S.REINTEGRATING,
    S.COMPLETED,
)


EXPECTED_TRANSITIONS = set(
    zip(NORMAL_SEQUENCE, NORMAL_SEQUENCE[1:])
)

EXPECTED_TRANSITIONS.update(
    (state, target)
    for state in NORMAL_SEQUENCE[:-1]
    for target in (S.FAILED, S.REQUIRES_RECONCILIATION)
)

EXPECTED_TRANSITIONS.update({
    (S.AWAITING_APPROVAL, S.VERIFYING),
    (S.REQUIRES_RECONCILIATION, S.EVIDENCE_PRESERVED),
    (S.REQUIRES_RECONCILIATION, S.VERIFYING),
    (S.REQUIRES_RECONCILIATION, S.FAILED),
})


@pytest.fixture
def remediation():
    return RemediationRecord(
        remediation_id="remediation-001",
        recovery_id="recovery-001",
        component_id="L1-PRIMARY-ACTIVE",
        active_component_id="L1-PRIMARY-STANDBY",
        formation="primary",
        layer_id=1,
        function="perimeter-defense",
        state=S.PREPARED,
        component_generation=2,
        active_component_generation=1,
        strategy_generation=0,
        policy_version="1",
        reason="Controlled compromise recovery.",
        created_at=NOW,
        updated_at=NOW,
    )


@pytest.fixture
def evidence(remediation):
    return TrustVerificationResult(
        verification_id="verification-001",
        verification_run_id="verification-run-001",
        remediation_id=remediation.remediation_id,
        component_id=remediation.component_id,
        active_component_id=remediation.active_component_id,
        component_generation=remediation.component_generation,
        active_component_generation=(
            remediation.active_component_generation
        ),
        strategy_generation=remediation.strategy_generation,
        verification_type=VerificationType.CONFIGURATION_INTEGRITY,
        verifier_id="test-verifier",
        result=VerificationOutcome.PASSED,
        configuration_digest="a" * 64,
        evidence_digest="b" * 64,
        attestation_key_id="test-verification-key",
        attestation="test-attestation-placeholder",
        policy_version=remediation.policy_version,
        verified_at=NOW,
        expires_at=EXPIRES,
    )


@pytest.fixture
def approval(evidence):
    return ReintegrationApproval(
        approval_id="approval-001",
        remediation_id=evidence.remediation_id,
        verification_run_id=evidence.verification_run_id,
        component_id=evidence.component_id,
        active_component_id=evidence.active_component_id,
        operator_id="test-operator",
        decision=ApprovalDecision.APPROVED,
        component_generation=evidence.component_generation,
        active_component_generation=(
            evidence.active_component_generation
        ),
        strategy_generation=evidence.strategy_generation,
        configuration_digest=evidence.configuration_digest,
        evidence_digest="c" * 64,
        policy_version=evidence.policy_version,
        authorization_key_id="test-authorization-key",
        authorization_proof="test-proof-placeholder",
        approved_at=NOW,
        expires_at=EXPIRES,
        reason="Controlled test authorization.",
    )


# Lifecycle contracts


def test_expected_enum_counts():
    assert len(RemediationState) == 10
    assert len(VerificationType) == 6
    assert len(VerificationOutcome) == 3
    assert len(ApprovalDecision) == 2


@pytest.mark.parametrize("current", tuple(S))
@pytest.mark.parametrize("target", tuple(S))
def test_complete_lifecycle_transition_matrix(current, target):
    if (current, target) in EXPECTED_TRANSITIONS:
        assert validate_remediation_transition(
            current, target
        ) is True
    else:
        with pytest.raises(ValueError):
            validate_remediation_transition(current, target)


@pytest.mark.parametrize("state", tuple(S))
def test_terminal_state_classification(state):
    assert is_terminal_remediation_state(state) == (
        state in {S.COMPLETED, S.FAILED}
    )


def test_transition_mapping_is_immutable():
    with pytest.raises(TypeError):
        ALLOWED_REMEDIATION_TRANSITIONS[S.PREPARED] = (
            frozenset({S.COMPLETED})
        )

    assert all(
        isinstance(targets, frozenset)
        for targets in ALLOWED_REMEDIATION_TRANSITIONS.values()
    )


@pytest.mark.parametrize("invalid", [None, 1, True, "PREPARED"])
def test_invalid_lifecycle_state_types(invalid):
    with pytest.raises(ValueError):
        validate_remediation_transition(invalid, S.QUARANTINED)

    with pytest.raises(ValueError):
        validate_remediation_transition(S.PREPARED, invalid)

    with pytest.raises(ValueError):
        is_terminal_remediation_state(invalid)


# Remediation record contracts


def test_valid_remediation_record(remediation):
    assert remediation.state is S.PREPARED
    assert remediation.completed_at is None
    assert remediation.failure_reason is None


def test_remediation_record_is_immutable(remediation):
    with pytest.raises(FrozenInstanceError):
        remediation.state = S.COMPLETED


@pytest.mark.parametrize("changes", [
    {"remediation_id": ""},
    {"recovery_id": " recovery-001"},
    {"component_id": ""},
    {"active_component_id": "L1-PRIMARY-ACTIVE"},
    {"formation": "invalid"},
    {"layer_id": 0},
    {"layer_id": 9},
    {"layer_id": True},
    {"function": ""},
    {"state": "PREPARED"},
    {"component_generation": -1},
    {"component_generation": True},
    {"active_component_generation": -1},
    {"strategy_generation": -1},
    {"policy_version": ""},
    {"reason": " "},
    {"created_at": NOW.replace(tzinfo=None)},
    {"updated_at": NOW - timedelta(seconds=1)},
    {"completed_at": NOW},
    {"failure_reason": "Unexpected failure."},
])
def test_invalid_remediation_record(remediation, changes):
    with pytest.raises(ValueError):
        replace(remediation, **changes)


def test_completed_remediation_requires_timestamp(remediation):
    with pytest.raises(ValueError):
        replace(remediation, state=S.COMPLETED)


def test_valid_completed_remediation(remediation):
    completed = replace(
        remediation,
        state=S.COMPLETED,
        completed_at=NOW,
    )

    assert completed.state is S.COMPLETED
    assert completed.completed_at == NOW


@pytest.mark.parametrize(
    "state",
    [S.FAILED, S.REQUIRES_RECONCILIATION],
)
def test_failure_states_require_reason(remediation, state):
    with pytest.raises(ValueError):
        replace(remediation, state=state)

    record = replace(
        remediation,
        state=state,
        failure_reason="Controlled failure.",
    )

    assert record.failure_reason == "Controlled failure."


# Trust-verification evidence contracts


def test_valid_verification_evidence(evidence):
    assert evidence.result is VerificationOutcome.PASSED
    assert evidence.expires_at > evidence.verified_at


def test_verification_evidence_is_immutable(evidence):
    with pytest.raises(FrozenInstanceError):
        evidence.result = VerificationOutcome.FAILED


@pytest.mark.parametrize("changes", [
    {"verification_id": ""},
    {"verification_run_id": ""},
    {"remediation_id": ""},
    {"active_component_id": "L1-PRIMARY-ACTIVE"},
    {"verifier_id": ""},
    {"component_generation": -1},
    {"active_component_generation": True},
    {"strategy_generation": -1},
    {"verification_type": "CONFIGURATION_INTEGRITY"},
    {"result": "PASSED"},
    {"configuration_digest": "a" * 63},
    {"configuration_digest": "A" * 64},
    {"evidence_digest": "g" * 64},
    {"attestation_key_id": ""},
    {"attestation": ""},
    {"policy_version": ""},
    {"verified_at": NOW.replace(tzinfo=None)},
    {"expires_at": NOW},
    {"expires_at": NOW - timedelta(seconds=1)},
    {"details": None},
])
def test_invalid_verification_evidence(evidence, changes):
    with pytest.raises(ValueError):
        replace(evidence, **changes)


@pytest.mark.parametrize("outcome", tuple(VerificationOutcome))
def test_all_verification_outcomes_are_representable(
    evidence, outcome
):
    assert replace(evidence, result=outcome).result is outcome


# Reintegration authorization contracts


def test_valid_approval(approval):
    assert approval.decision is ApprovalDecision.APPROVED
    assert approval.is_available_at(NOW) is True


def test_approval_is_immutable(approval):
    with pytest.raises(FrozenInstanceError):
        approval.operator_id = "another-operator"


@pytest.mark.parametrize("changes", [
    {"approval_id": ""},
    {"operator_id": ""},
    {"verification_run_id": ""},
    {"active_component_id": "L1-PRIMARY-ACTIVE"},
    {"decision": "APPROVED"},
    {"component_generation": -1},
    {"active_component_generation": True},
    {"strategy_generation": -1},
    {"configuration_digest": "invalid"},
    {"evidence_digest": "B" * 64},
    {"policy_version": ""},
    {"authorization_key_id": ""},
    {"authorization_proof": ""},
    {"reason": ""},
    {"approved_at": NOW.replace(tzinfo=None)},
    {"expires_at": NOW},
    {"consumed_at": NOW - timedelta(seconds=1)},
    {"consumed_at": EXPIRES},
    {"revoked_at": NOW - timedelta(seconds=1)},
    {"consumed_at": NOW, "revoked_at": NOW},
])
def test_invalid_approval(approval, changes):
    with pytest.raises(ValueError):
        replace(approval, **changes)


@pytest.mark.parametrize("timestamp, expected", [
    (NOW - timedelta(seconds=1), False),
    (NOW, True),
    (NOW + timedelta(minutes=5), True),
    (EXPIRES - timedelta(microseconds=1), True),
    (EXPIRES, False),
    (EXPIRES + timedelta(seconds=1), False),
])
def test_approval_validity_boundaries(
    approval, timestamp, expected
):
    assert approval.is_available_at(timestamp) is expected


def test_consumed_approval_is_unavailable(approval):
    consumed = replace(approval, consumed_at=NOW)
    assert consumed.is_available_at(NOW) is False


def test_revoked_approval_is_unavailable(approval):
    revoked = replace(approval, revoked_at=NOW)
    assert revoked.is_available_at(NOW) is False


def test_rejected_approval_is_unavailable(approval):
    rejected = replace(
        approval,
        decision=ApprovalDecision.REJECTED,
    )

    assert rejected.is_available_at(NOW) is False


@pytest.mark.parametrize("changes", [
    {"consumed_at": NOW},
    {"revoked_at": NOW},
])
def test_rejected_approval_cannot_be_consumed_or_revoked(
    approval, changes
):
    with pytest.raises(ValueError):
        replace(
            approval,
            decision=ApprovalDecision.REJECTED,
            **changes,
        )


def test_approval_rejects_naive_timestamp(approval):
    with pytest.raises(ValueError):
        approval.is_available_at(
            NOW.replace(tzinfo=None)
        )
