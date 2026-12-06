from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone

import pytest

from backend.app.core.component_manager import (
    ComponentRole,
    ComponentStatus,
    Formation,
)
from backend.app.core.aslfr_failure_evidence import (
    component_snapshot_fingerprint,
)
from backend.app.core.aslfr_recovery_coordination import (
    RecoveryCoordinationService,
    RecoveryCoordinationState as State,
    RecoveryVerificationEvidence,
    VERIFICATION_ASSERTIONS,
    FENCING_ASSERTIONS,
)

from test_aslfr_replacement_safeguards import (
    make_case,
    NOW,
    AGE,
)


def prepare(case, **changes):
    context = {
        "expected_observer_id": "observer",
        "prepared_at": NOW,
        "max_age": AGE,
    }

    context.update(changes)

    return RecoveryCoordinationService.prepare(
        *case, **context,
    )


def verification_case(
    status=ComponentStatus.UNAVAILABLE,
    *,
    replacement_changes=None,
    evidence_changes=None,
):
    case = make_case(
        status,
        replacement_changes=replacement_changes,
    )

    active, standby = case[:2]

    plan = prepare(case)

    # Construct expected results independently of the
    # coordination implementation.
    active_result = replace(
        active,
        role=ComponentRole.STANDBY,
        standby_for=standby.component_id,
        status=(
            ComponentStatus.FENCED
            if status in (
                ComponentStatus.COMPROMISED,
                ComponentStatus.FENCED,
            )
            else status
        ),
        config_verified=(
            False
            if status in (
                ComponentStatus.COMPROMISED,
                ComponentStatus.FENCED,
            )
            else active.config_verified
        ),
        component_generation=active.component_generation + 1,
    )

    standby_result = replace(
        standby,
        role=ComponentRole.ACTIVE,
        standby_for=None,
        component_generation=standby.component_generation + 1,
    )

    values = {
        "preparation_id": plan.preparation_id,
        "recovery_id": "laboratory-recovery-001",
        "verifier_id": "independent-verifier",
        "observed_at": NOW,
        "journal_digest": "d" * 64,
        "journal_state": "COMPLETED",
        "active_result_fingerprint":
            component_snapshot_fingerprint(active_result),
        "standby_result_fingerprint":
            component_snapshot_fingerprint(standby_result),
        "record_digest": "e" * 64,
        **{
            name: True for name in VERIFICATION_ASSERTIONS
        },
        **{
            name: True for name in FENCING_ASSERTIONS
        },
    }

    values.update(evidence_changes or {})

    return (
        *case,
        active_result,
        standby_result,
        RecoveryVerificationEvidence(**values),
    )


def verify(*case, **changes):
    context = {
        "expected_observer_id": "observer",
        "expected_verifier_id": "independent-verifier",
        "expected_recovery_id": "laboratory-recovery-001",
        "prepared_at": NOW,
        "evaluated_at": NOW,
        "max_age": AGE,
    }

    context.update(changes)

    return RecoveryCoordinationService.verify(
        *case, **context,
    )


@pytest.fixture
def case():
    return verification_case()


@pytest.mark.parametrize(
    "status",
    [
        ComponentStatus.UNAVAILABLE,
        ComponentStatus.COMPROMISED,
        ComponentStatus.FENCED,
    ],
)
def test_valid_recovery_preparation(status):
    case = verification_case(status)
    plan = prepare(case[:6])

    assert plan.state is State.PREPARED
    assert plan.reasons == ()
    assert plan.expected_active_fingerprint == (
        component_snapshot_fingerprint(case[6])
    )
    assert plan.expected_standby_fingerprint == (
        component_snapshot_fingerprint(case[7])
    )
    assert plan.recovery_authorized is False


@pytest.mark.parametrize(
    "status",
    [
        ComponentStatus.UNAVAILABLE,
        ComponentStatus.COMPROMISED,
        ComponentStatus.FENCED,
    ],
)
def test_consistent_recovery_verification(status):
    result = verify(*verification_case(status))

    assert result.state is State.VERIFIED_CONSISTENT
    assert result.reasons == ()


@pytest.mark.parametrize(
    "attribute",
    [
        "operational_evidence_authenticated",
        "durable_commit_verified",
        "durable_ownership_verified",
        "independent_verifier_authenticated",
        "actual_fencing_verified",
        "operational_recovery_completed",
        "recovery_authorized",
        "automatic_recovery_authorized",
        "component_mutation_authorized",
    ],
)
def test_no_operational_authority(case, attribute):
    assert getattr(verify(*case), attribute) is False


@pytest.mark.parametrize(
    "attribute",
    [
        "recovery_authorized",
        "automatic_recovery_authorized",
        "component_mutation_authorized",
        "durable_preparation_established",
    ],
)
def test_no_preparation_authority(case, attribute):
    assert getattr(prepare(case[:6]), attribute) is False


@pytest.mark.parametrize(
    "value,expected",
    [
        (False, State.BLOCKED),
        (None, State.INDETERMINATE),
    ],
)
def test_replacement_failure_propagates(value, expected):
    case = verification_case(
        replacement_changes={
            "ownership_clear_reported": value
        }
    )

    assert prepare(case[:6]).state is expected
    assert verify(*case).state is expected


@pytest.mark.parametrize(
    "name",
    VERIFICATION_ASSERTIONS,
)
@pytest.mark.parametrize(
    "value,expected",
    [
        (True, State.VERIFIED_CONSISTENT),
        (False, State.BLOCKED),
        (None, State.INDETERMINATE),
    ],
)
def test_verification_assertions(name, value, expected):
    case = verification_case(
        evidence_changes={name: value}
    )

    assert verify(*case).state is expected


@pytest.mark.parametrize(
    "status",
    [
        ComponentStatus.COMPROMISED,
        ComponentStatus.FENCED,
    ],
)
@pytest.mark.parametrize("name", FENCING_ASSERTIONS)
@pytest.mark.parametrize(
    "value,expected",
    [
        (True, State.VERIFIED_CONSISTENT),
        (False, State.BLOCKED),
        (None, State.INDETERMINATE),
    ],
)
def test_required_fencing_assertions(
    status, name, value, expected
):
    case = verification_case(
        status,
        evidence_changes={name: value},
    )

    assert verify(*case).state is expected


@pytest.mark.parametrize("name", FENCING_ASSERTIONS)
def test_unavailability_optional_fencing_assertions(name):
    case = verification_case(
        evidence_changes={name: None},
    )

    assert verify(*case).state is State.VERIFIED_CONSISTENT


@pytest.mark.parametrize(
    "journal_state",
    [
        "PREPARED",
        "ABORTED",
        "REQUIRES_RECONCILIATION",
    ],
)
def test_nonterminal_or_unsuccessful_journal(journal_state):
    case = verification_case(
        evidence_changes={
            "journal_state": journal_state,
        }
    )

    result = verify(*case)

    assert result.state is State.BLOCKED
    assert "JOURNAL_NOT_COMPLETED" in result.reasons


@pytest.mark.parametrize(
    "field,value",
    [
        ("preparation_id", "f" * 64),
        ("recovery_id", "other-recovery"),
        ("verifier_id", "other-verifier"),
        ("active_result_fingerprint", "f" * 64),
        ("standby_result_fingerprint", "f" * 64),
    ],
)
def test_verification_binding(field, value):
    case = verification_case(
        evidence_changes={field: value}
    )

    assert verify(*case).state is State.BLOCKED


def test_verifier_identity_separation():
    case = verification_case(
        evidence_changes={
            "verifier_id": "observer",
        }
    )

    result = verify(
        *case,
        expected_verifier_id="observer",
    )

    assert result.state is State.BLOCKED
    assert "VERIFIER_OBSERVER_COLLISION" in result.reasons


@pytest.mark.parametrize("position", [6, 7])
@pytest.mark.parametrize(
    "field,value",
    [
        ("component_generation", 50),
        ("function", "other-function"),
        ("formation", Formation.SECONDARY),
        ("layer_id", 2),
    ],
)
def test_result_snapshot_mismatch(case, position, field, value):
    arguments = list(case)

    arguments[position] = replace(
        arguments[position],
        **{field: value},
    )

    result = verify(*arguments)

    assert result.state is State.BLOCKED


@pytest.mark.parametrize("position", [6, 7])
def test_consistently_rebound_wrong_result(case, position):
    arguments = list(case)

    arguments[position] = replace(
        arguments[position],
        component_generation=50,
    )

    field = (
        "active_result_fingerprint"
        if position == 6
        else "standby_result_fingerprint"
    )

    arguments[-1] = replace(
        arguments[-1],
        **{
            field: component_snapshot_fingerprint(
                arguments[position]
            )
        },
    )

    result = verify(*arguments)

    assert result.state is State.BLOCKED


def test_compromised_component_cannot_lose_fencing():
    arguments = list(
        verification_case(ComponentStatus.COMPROMISED)
    )

    arguments[6] = replace(
        arguments[6],
        status=ComponentStatus.UNAVAILABLE,
    )

    arguments[-1] = replace(
        arguments[-1],
        active_result_fingerprint=(
            component_snapshot_fingerprint(arguments[6])
        ),
    )

    assert verify(*arguments).state is State.BLOCKED


@pytest.mark.parametrize("position", [6, 7, 8])
def test_missing_verification_inputs(case, position):
    arguments = list(case)
    arguments[position] = None

    assert verify(*arguments).state is State.INDETERMINATE


@pytest.mark.parametrize(
    "delta,expected",
    [
        (timedelta(0), State.VERIFIED_CONSISTENT),
        (AGE, State.VERIFIED_CONSISTENT),
        (
            AGE + timedelta(microseconds=1),
            State.BLOCKED,
        ),
        (
            -timedelta(microseconds=1),
            State.BLOCKED,
        ),
    ],
)
def test_verification_freshness(case, delta, expected):
    assert verify(
        *case,
        evaluated_at=NOW + delta,
    ).state is expected


@pytest.mark.parametrize(
    "delta",
    [
        timedelta(microseconds=1),
        -timedelta(microseconds=1),
    ],
)
def test_invalid_verification_observation_time(delta):
    case = verification_case(
        evidence_changes={
            "observed_at": NOW + delta,
        }
    )

    assert verify(*case).state is State.BLOCKED


def test_underlying_evidence_expiry():
    # Prepare at the original observation time, but reject
    # verification after the evidence lifetime.
    case = verification_case()

    result = verify(
        *case,
        evaluated_at=NOW+AGE+timedelta(seconds=1),
    )

    assert result.state is State.BLOCKED
    assert "UNDERLYING_EVIDENCE_EXPIRED" in result.reasons


def test_oldest_observation_bounds_preparation():
    case = list(make_case())

    older_health = replace(
        case[3],
        observations=tuple(
            replace(
                observation,
                observed_at=NOW-timedelta(minutes=2),
            )
            for observation in case[3].observations
        ),
    )

    case[3] = older_health

    case[2] = replace(
        case[2],
        health_assessment_id=older_health.assessment_id,
    )

    from backend.app.core.aslfr_failure_evidence import (
        RecoveryEligibilityService,
    )

    failure = RecoveryEligibilityService.assess(
        case[0],
        case[2],
        case[3],
        expected_observer_id="observer",
        evaluated_at=NOW,
        max_age=AGE,
    )

    case[5] = replace(
        case[5],
        failure_assessment_id=failure.assessment_id,
    )

    plan = prepare(case)

    assert plan.state is State.PREPARED
    assert plan.evidence_valid_until == (
        NOW+timedelta(minutes=3)
    )

    complete = verification_case()

    evidence = replace(
        complete[-1],
        preparation_id=plan.preparation_id,
    )

    result = verify(
        *case,
        complete[6],
        complete[7],
        evidence,
        evaluated_at=NOW+timedelta(minutes=4),
    )

    assert result.state is State.BLOCKED
    assert "UNDERLYING_EVIDENCE_EXPIRED" in result.reasons


@pytest.mark.parametrize(
    "name",
    [*VERIFICATION_ASSERTIONS, *FENCING_ASSERTIONS],
)
@pytest.mark.parametrize(
    "value",
    [0, 1, "true", [], {}],
)
def test_invalid_assertion_types(case, name, value):
    with pytest.raises((TypeError, ValueError)):
        replace(case[-1], **{name: value})


@pytest.mark.parametrize(
    "field,value",
    [
        ("preparation_id", "invalid"),
        ("recovery_id", ""),
        ("verifier_id", " verifier"),
        ("journal_digest", "A" * 64),
        ("journal_state", "SUCCESS"),
        ("journal_state", None),
        ("active_result_fingerprint", ""),
        ("standby_result_fingerprint", None),
        ("record_digest", "invalid"),
        ("observed_at", datetime(2026, 1, 1)),
        ("observed_at", "2026-01-01"),
    ],
)
def test_invalid_evidence_fields(case, field, value):
    with pytest.raises((TypeError, ValueError)):
        replace(case[-1], **{field: value})


@pytest.mark.parametrize(
    "age",
    [
        timedelta(0),
        timedelta(seconds=-1),
        AGE+timedelta(microseconds=1),
        300,
        True,
        None,
    ],
)
def test_invalid_age(case, age):
    with pytest.raises((TypeError, ValueError)):
        verify(*case, max_age=age)


@pytest.mark.parametrize("position", list(range(9)))
def test_invalid_argument_types(case, position):
    arguments = list(case)
    arguments[position] = {}

    with pytest.raises((TypeError, ValueError)):
        verify(*arguments)


def test_preparation_immutable(case):
    result = prepare(case[:6])

    with pytest.raises(FrozenInstanceError):
        result.state = State.BLOCKED


def test_evidence_immutable(case):
    with pytest.raises(FrozenInstanceError):
        case[-1].verifier_id = "changed"


def test_verification_immutable(case):
    result = verify(*case)

    with pytest.raises(FrozenInstanceError):
        result.state = State.BLOCKED


def test_detached_evidence_payload(case):
    evidence = case[-1]
    before = evidence.evidence_id

    payload = evidence.payload()
    payload["journal_state"] = "ABORTED"

    assert evidence.evidence_id == before


def test_deterministic_preparation(case):
    first = prepare(case[:6])
    second = prepare(case[:6])

    assert first == second
    assert first.preparation_id == second.preparation_id


def test_deterministic_verification(case):
    first = verify(*case)
    second = verify(*case)

    assert first == second
    assert first.assessment_id == second.assessment_id


def test_component_snapshots_not_modified(case):
    before = {
        index: replace(case[index])
        for index in (0, 1, 6, 7)
    }

    prepare(case[:6])
    verify(*case)

    for index, snapshot in before.items():
        assert case[index] == snapshot


def test_utc_equivalence(case):
    evidence = case[-1]

    equivalent = replace(
        evidence,
        observed_at=NOW.astimezone(
            timezone(timedelta(hours=5, minutes=30))
        ),
    )

    assert equivalent.evidence_id == evidence.evidence_id


def test_blocked_precedes_indeterminate():
    case = verification_case(
        evidence_changes={
            "verifier_id": "other-verifier",
            "ownership_release_reported": None,
        }
    )

    result = verify(*case)

    assert result.state is State.BLOCKED
    assert "VERIFIER_ID_MISMATCH" in result.reasons


def test_assessment_id_binds_verification_time(case):
    first = verify(*case)

    second = verify(
        *case,
        evaluated_at=NOW+timedelta(seconds=1),
    )

    assert first.state is State.VERIFIED_CONSISTENT
    assert second.state is State.VERIFIED_CONSISTENT
    assert first.assessment_id != second.assessment_id


def test_no_execution_interface():
    for name in (
        "execute",
        "failover",
        "promote",
        "fence",
        "commit",
        "recover",
    ):
        assert not hasattr(RecoveryCoordinationService, name)
