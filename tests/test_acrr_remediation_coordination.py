"""Permanent regression for ACRR remediation coordination."""

from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta

import pytest

from test_acrr_remediation_safeguards import (
    make_case,
    NOW,
    AGE,
    OBSERVER,
)

from backend.app.core.acrr_remediation_coordination import (
    RemediationCoordinationService,
    RemediationCoordinationState,
    RemediationVerificationEvidence,
    VERIFICATION_CHECKS,
)

from backend.app.core.aslfr_failure_evidence import (
    component_snapshot_fingerprint,
)

from backend.app.core.acrr_remediation_evidence import (
    remediation_record_fingerprint,
)

from backend.app.core.health_integration import (
    HealthIntegrationService,
)

from backend.app.models.health_models import (
    HealthObservation,
    HealthDomain,
    HealthState,
)


VERIFIER = "independent-laboratory-verifier"
VERIFICATION_ID = "laboratory-verification-1"
VERIFY_AT = NOW + timedelta(seconds=1)

DIGEST_FIELDS = (
    "preparation_id",
    "journal_digest",
    "remediation_record_id",
    "target_result_fingerprint",
    "active_result_fingerprint",
    "revision_id",
    "configuration_digest",
    "post_health_assessment_id",
    "record_digest",
)

AUTHORITY_FIELDS = (
    "operational_evidence_authenticated",
    "independent_verifier_authenticated",
    "durable_journal_verified",
    "durable_ownership_verified",
    "operational_remediation_completed",
    "remediation_authorized",
    "automatic_remediation_authorized",
    "reintegration_authorized",
    "trust_restoration_authorized",
    "component_mutation_authorized",
)


def prepare(case):
    return RemediationCoordinationService.prepare(
        *case,
        expected_observer_id=OBSERVER,
        prepared_at=NOW,
        max_age=AGE,
    )


def make_post_health(
    component_id,
    *,
    state=HealthState.HEALTHY,
    observer=VERIFIER,
    observed_at=VERIFY_AT,
    evaluated_at=VERIFY_AT,
    domains=tuple(HealthDomain),
    max_age=AGE,
):
    observations = tuple(
        HealthObservation(
            component_id=component_id,
            domain=domain,
            state=state,
            observer_id=observer,
            observed_at=observed_at,
            evidence_digest="a" * 64,
        )
        for domain in domains
    )

    return HealthIntegrationService.evaluate(
        observations,
        component_id=component_id,
        evaluated_at=evaluated_at,
        max_age=max_age,
    )


def make_verification_case():
    initial = make_case()

    record, target, active, _, _, policy, revision = initial[:7]

    preparation = prepare(initial)

    post_health = make_post_health(target.component_id)

    evidence = RemediationVerificationEvidence(
        preparation_id=preparation.preparation_id,
        remediation_id=record.remediation_id,
        verification_id=VERIFICATION_ID,
        verifier_id=VERIFIER,
        observed_at=VERIFY_AT,
        journal_digest="b" * 64,
        remediation_record_id=
            remediation_record_fingerprint(record),
        target_result_fingerprint=
            component_snapshot_fingerprint(target),
        active_result_fingerprint=
            component_snapshot_fingerprint(active),
        revision_id=revision.revision_id,
        configuration_digest=policy.configuration_digest,
        post_health_assessment_id=post_health.assessment_id,
        record_digest="c" * 64,
        **{name: True for name in VERIFICATION_CHECKS},
    )

    return (
        *initial,
        record,
        target,
        active,
        revision,
        post_health,
        evidence,
    )


def verify_case(
    case,
    *,
    evaluated_at=VERIFY_AT,
    verifier=VERIFIER,
    verification_id=VERIFICATION_ID,
):
    return RemediationCoordinationService.verify(
        *case,
        expected_observer_id=OBSERVER,
        expected_verifier_id=verifier,
        expected_verification_id=verification_id,
        prepared_at=NOW,
        evaluated_at=evaluated_at,
        max_age=AGE,
    )


def test_preparation_is_consistent():
    result = prepare(make_case())

    assert result.state is RemediationCoordinationState.PREPARED
    assert result.evidence_valid_until == NOW + AGE
    assert not result.reasons

    assert result.remediation_authorized is False
    assert result.automatic_remediation_authorized is False
    assert result.ownership_reserved is False
    assert result.durable_preparation_established is False
    assert result.reintegration_authorized is False
    assert result.trust_restoration_authorized is False
    assert result.component_mutation_authorized is False


def test_preparation_deterministic():
    assert (
        prepare(make_case()).preparation_id
        == prepare(make_case()).preparation_id
    )


def test_preparation_missing_safeguard():
    case = list(make_case())
    case[8] = None

    result = prepare(case)

    assert result.state is RemediationCoordinationState.INDETERMINATE
    assert result.evidence_valid_until is None


def test_preparation_denied_policy():
    case = list(make_case())

    case[5] = replace(
        case[5],
        remediation_permitted=False,
    )

    assert prepare(case).state is RemediationCoordinationState.BLOCKED


def test_complete_verification_case():
    result = verify_case(make_verification_case())

    assert (
        result.state
        is RemediationCoordinationState.VERIFIED_CONSISTENT
    )

    assert not result.reasons

    for field in AUTHORITY_FIELDS:
        assert getattr(result, field) is False


def test_verification_identity_deterministic():
    assert (
        verify_case(make_verification_case()).assessment_id
        == verify_case(make_verification_case()).assessment_id
    )


@pytest.mark.parametrize("field", VERIFICATION_CHECKS)
def test_false_verification_assertion_blocks(field):
    case = list(make_verification_case())

    case[-1] = replace(
        case[-1],
        **{field: False},
    )

    result = verify_case(case)

    assert result.state is RemediationCoordinationState.BLOCKED
    assert field.upper() + "_FALSE" in result.reasons
    assert result.remediation_authorized is False


@pytest.mark.parametrize("field", VERIFICATION_CHECKS)
def test_unknown_verification_assertion_indeterminate(field):
    case = list(make_verification_case())

    case[-1] = replace(
        case[-1],
        **{field: None},
    )

    result = verify_case(case)

    assert result.state is RemediationCoordinationState.INDETERMINATE
    assert field.upper() + "_UNKNOWN" in result.reasons


@pytest.mark.parametrize("index", [9, 10, 11, 12, 13, 14])
def test_missing_result_evidence(index):
    case = list(make_verification_case())
    case[index] = None

    result = verify_case(case)

    assert (
        result.state
        is not RemediationCoordinationState.VERIFIED_CONSISTENT
    )

    assert result.remediation_authorized is False


@pytest.mark.parametrize(
    "field",
    [
        "preparation_id",
        "remediation_record_id",
        "target_result_fingerprint",
        "active_result_fingerprint",
        "revision_id",
        "configuration_digest",
        "post_health_assessment_id",
    ],
)
def test_mismatched_binding_blocks(field):
    case = list(make_verification_case())

    case[-1] = replace(
        case[-1],
        **{field: "0" * 64},
    )

    assert verify_case(case).state is RemediationCoordinationState.BLOCKED


@pytest.mark.parametrize(
    "field",
    ["remediation_id", "verification_id", "verifier_id"],
)
def test_mismatched_verification_identity(field):
    case = list(make_verification_case())

    case[-1] = replace(
        case[-1],
        **{field: "different-identity"},
    )

    assert verify_case(case).state is RemediationCoordinationState.BLOCKED


def test_observer_verifier_collision():
    result = verify_case(
        make_verification_case(),
        verifier=OBSERVER,
    )

    assert result.state is RemediationCoordinationState.BLOCKED
    assert "VERIFIER_OBSERVER_COLLISION" in result.reasons


def test_expired_preparation():
    result = verify_case(
        make_verification_case(),
        evaluated_at=NOW + AGE + timedelta(microseconds=1),
    )

    assert result.state is RemediationCoordinationState.BLOCKED
    assert "PREPARATION_EVIDENCE_EXPIRED" in result.reasons


def test_verification_before_preparation():
    result = verify_case(
        make_verification_case(),
        evaluated_at=NOW - timedelta(microseconds=1),
    )

    assert result.state is RemediationCoordinationState.BLOCKED
    assert "VERIFICATION_PRECEDES_PREPARATION" in result.reasons


def test_future_verification_evidence():
    case = list(make_verification_case())

    case[-1] = replace(
        case[-1],
        observed_at=VERIFY_AT + timedelta(seconds=1),
    )

    result = verify_case(case)

    assert result.state is RemediationCoordinationState.BLOCKED
    assert "FUTURE_VERIFICATION_EVIDENCE" in result.reasons


def test_preparation_preceding_verification_evidence():
    case = list(make_verification_case())

    case[-1] = replace(
        case[-1],
        observed_at=NOW - timedelta(seconds=1),
    )

    result = verify_case(case)

    assert result.state is RemediationCoordinationState.BLOCKED
    assert (
        "VERIFICATION_EVIDENCE_PRECEDES_PREPARATION"
        in result.reasons
    )


@pytest.mark.parametrize(
    "state,expected",
    [
        (HealthState.DEGRADED, RemediationCoordinationState.BLOCKED),
        (HealthState.UNAVAILABLE, RemediationCoordinationState.BLOCKED),
        (
            HealthState.INDETERMINATE,
            RemediationCoordinationState.INDETERMINATE,
        ),
    ],
)
def test_post_health_state(state, expected):
    case = list(make_verification_case())

    case[13] = make_post_health(
        case[1].component_id,
        state=state,
    )

    case[-1] = replace(
        case[-1],
        post_health_assessment_id=case[13].assessment_id,
    )

    assert verify_case(case).state is expected


def test_incomplete_post_health():
    case = list(make_verification_case())

    case[13] = make_post_health(
        case[1].component_id,
        domains=tuple(HealthDomain)[:1],
    )

    case[-1] = replace(
        case[-1],
        post_health_assessment_id=case[13].assessment_id,
    )

    result = verify_case(case)

    assert result.state is RemediationCoordinationState.INDETERMINATE
    assert "POST_HEALTH_INCOMPLETE" in result.reasons


def test_post_health_wrong_component():
    case = list(make_verification_case())

    case[13] = make_post_health("different-component")

    case[-1] = replace(
        case[-1],
        post_health_assessment_id=case[13].assessment_id,
    )

    result = verify_case(case)

    assert result.state is RemediationCoordinationState.BLOCKED
    assert "POST_HEALTH_COMPONENT_MISMATCH" in result.reasons


def test_post_health_wrong_verifier():
    case = list(make_verification_case())

    case[13] = make_post_health(
        case[1].component_id,
        observer=OBSERVER,
    )

    case[-1] = replace(
        case[-1],
        post_health_assessment_id=case[13].assessment_id,
    )

    result = verify_case(case)

    assert result.state is RemediationCoordinationState.BLOCKED
    assert "POST_HEALTH_VERIFIER_MISMATCH" in result.reasons


def test_post_health_original_freshness_is_preserved():
    case = list(make_verification_case())

    case[13] = make_post_health(
        case[1].component_id,
        observed_at=NOW,
        evaluated_at=NOW,
        max_age=timedelta(microseconds=1),
    )

    case[-1] = replace(
        case[-1],
        post_health_assessment_id=case[13].assessment_id,
    )

    result = verify_case(case)

    assert result.state is RemediationCoordinationState.INDETERMINATE
    assert "POST_HEALTH_INCONCLUSIVE" in result.reasons


def test_target_generation_change_blocks():
    case = list(make_verification_case())

    case[10] = replace(
        case[10],
        component_generation=
            case[10].component_generation + 1,
    )

    case[-1] = replace(
        case[-1],
        target_result_fingerprint=
            component_snapshot_fingerprint(case[10]),
    )

    result = verify_case(case)

    assert result.state is RemediationCoordinationState.BLOCKED
    assert "TARGET_SNAPSHOT_CHANGED" in result.reasons


def test_active_generation_change_blocks():
    case = list(make_verification_case())

    case[11] = replace(
        case[11],
        component_generation=
            case[11].component_generation + 1,
    )

    case[-1] = replace(
        case[-1],
        active_result_fingerprint=
            component_snapshot_fingerprint(case[11]),
    )

    result = verify_case(case)

    assert result.state is RemediationCoordinationState.BLOCKED
    assert "ACTIVE_SNAPSHOT_CHANGED" in result.reasons


def test_strategy_revision_change_blocks():
    case = list(make_verification_case())

    case[12] = replace(
        case[12],
        strategy_generation=
            case[12].strategy_generation + 1,
    )

    result = verify_case(case)

    assert result.state is RemediationCoordinationState.BLOCKED
    assert "STRATEGY_REVISION_CHANGED" in result.reasons


def test_remediation_record_change_blocks():
    case = list(make_verification_case())

    case[9] = replace(
        case[9],
        reason="Different laboratory remediation reason",
    )

    case[-1] = replace(
        case[-1],
        remediation_record_id=
            remediation_record_fingerprint(case[9]),
    )

    result = verify_case(case)

    assert result.state is RemediationCoordinationState.BLOCKED
    assert "REMEDIATION_RECORD_CHANGED" in result.reasons


@pytest.mark.parametrize("field", DIGEST_FIELDS)
@pytest.mark.parametrize(
    "invalid",
    ["", "A" * 64, "g" * 64, None, 1],
)
def test_invalid_verification_digest(field, invalid):
    evidence = make_verification_case()[-1]

    with pytest.raises((TypeError, ValueError)):
        replace(evidence, **{field: invalid})


@pytest.mark.parametrize("field", DIGEST_FIELDS)
def test_digest_identity_binding(field):
    evidence = make_verification_case()[-1]

    assert replace(
        evidence,
        **{field: "9" * 64},
    ).evidence_id != evidence.evidence_id


@pytest.mark.parametrize("field", VERIFICATION_CHECKS)
@pytest.mark.parametrize(
    "invalid",
    [0, 1, "true", [], {}],
)
def test_invalid_verification_assertion(field, invalid):
    evidence = make_verification_case()[-1]

    with pytest.raises(TypeError):
        replace(evidence, **{field: invalid})


@pytest.mark.parametrize("field", VERIFICATION_CHECKS)
def test_verification_assertion_identity_binding(field):
    evidence = make_verification_case()[-1]

    assert replace(
        evidence,
        **{field: False},
    ).evidence_id != evidence.evidence_id

    assert replace(
        evidence,
        **{field: None},
    ).evidence_id != evidence.evidence_id


@pytest.mark.parametrize(
    "invalid",
    [datetime(2026, 1, 1), None, "2026-01-01", 1],
)
def test_invalid_verification_timestamp(invalid):
    evidence = make_verification_case()[-1]

    with pytest.raises((TypeError, ValueError)):
        replace(evidence, observed_at=invalid)


@pytest.mark.parametrize("field", AUTHORITY_FIELDS)
@pytest.mark.parametrize(
    "state",
    [
        RemediationCoordinationState.BLOCKED,
        RemediationCoordinationState.INDETERMINATE,
        RemediationCoordinationState.VERIFIED_CONSISTENT,
    ],
)
def test_no_authority_from_any_verification_state(field, state):
    result = verify_case(make_verification_case())

    result = replace(result, state=state)

    assert getattr(result, field) is False


def test_verification_evidence_is_immutable():
    evidence = make_verification_case()[-1]

    with pytest.raises(FrozenInstanceError):
        evidence.verifier_id = "changed"


def test_preparation_is_immutable():
    result = prepare(make_case())

    with pytest.raises(FrozenInstanceError):
        result.expected_observer_id = "changed"
