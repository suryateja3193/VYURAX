from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone

import pytest

from backend.app.core.component_manager import (
    ComponentRole,
    ComponentStatus,
    Formation,
    SecurityComponent,
)
from backend.app.core.aslfr_failure_evidence import (
    FailureKind,
    RecoveryFailureEvidence,
    RecoveryEligibilityService,
    REQUIRED_ASSERTIONS,
    component_snapshot_fingerprint,
)
from backend.app.core.aslfr_replacement_safeguards import (
    ReplacementEvidence,
    ReplacementState as State,
    ReplacementSafeguardService,
    REPLACEMENT_ASSERTIONS,
    FENCING_ASSERTIONS,
)
from backend.app.core.health_integration import (
    IntegratedHealthAssessment,
)
from backend.app.models.health_models import (
    HealthDomain,
    HealthObservation,
    HealthState,
)


NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
AGE = timedelta(minutes=5)
MAX_GENERATION = 2**63 - 1


def health(
    component,
    *,
    state=HealthState.HEALTHY,
    observer="observer",
    observed_at=NOW,
    evaluated_at=NOW,
    domains=tuple(HealthDomain),
):
    return IntegratedHealthAssessment(
        component_id=component.component_id,
        evaluated_at=evaluated_at,
        max_age=AGE,
        observations=tuple(
            HealthObservation(
                component_id=component.component_id,
                domain=domain,
                state=(
                    state if index == 0
                    else HealthState.HEALTHY
                ),
                observer_id=observer,
                observed_at=observed_at,
                evidence_digest="a" * 64,
            )
            for index, domain in enumerate(domains)
        ),
    )


def make_case(
    status=ComponentStatus.UNAVAILABLE,
    *,
    active_changes=None,
    standby_changes=None,
    health_changes=None,
    failure_changes=None,
    replacement_changes=None,
    evaluated_at=NOW,
):
    active = SecurityComponent(
        component_id="L1-PRIMARY-ACTIVE",
        formation=Formation.PRIMARY,
        layer_id=1,
        function="perimeter",
        role=ComponentRole.ACTIVE,
        status=status,
        standby_for=None,
        config_verified=False,
        component_generation=10,
    )

    standby = SecurityComponent(
        component_id="L1-PRIMARY-STANDBY",
        formation=Formation.PRIMARY,
        layer_id=1,
        function="perimeter",
        role=ComponentRole.STANDBY,
        status=ComponentStatus.HEALTHY,
        standby_for=active.component_id,
        config_verified=True,
        component_generation=20,
    )

    active = replace(active, **(active_changes or {}))
    standby = replace(standby, **(standby_changes or {}))

    active_health = health(
        active,
        state=(
            HealthState.UNAVAILABLE
            if status is ComponentStatus.UNAVAILABLE
            else HealthState.HEALTHY
        ),
    )

    standby_health = health(
        standby, **(health_changes or {})
    )

    failure_values = {
        "component_id": active.component_id,
        "formation": active.formation.value,
        "layer_id": active.layer_id,
        "component_generation":
            active.component_generation,
        "component_fingerprint":
            component_snapshot_fingerprint(active),
        "observer_id": "observer",
        "observed_at": NOW,
        "failure_kind": (
            FailureKind.UNAVAILABILITY
            if status is ComponentStatus.UNAVAILABLE
            else FailureKind.CONFIRMED_COMPROMISE
        ),
        "record_digest": "b" * 64,
        "health_assessment_id":
            active_health.assessment_id,
        **{
            name: True
            for name in REQUIRED_ASSERTIONS
        },
        "compromise_evidence_consistent": (
            None
            if status is ComponentStatus.UNAVAILABLE
            else True
        ),
    }

    failure_values.update(failure_changes or {})

    failure_evidence = RecoveryFailureEvidence(
        **failure_values
    )

    failure = RecoveryEligibilityService.assess(
        active,
        failure_evidence,
        active_health,
        expected_observer_id="observer",
        evaluated_at=evaluated_at,
        max_age=AGE,
    )

    values = {
        "active_fingerprint":
            component_snapshot_fingerprint(active),
        "standby_fingerprint":
            component_snapshot_fingerprint(standby),
        "failure_assessment_id":
            failure.assessment_id,
        "standby_health_assessment_id":
            standby_health.assessment_id,
        "observer_id": "observer",
        "observed_at": NOW,
        "record_digest": "c" * 64,
        **{
            name: True
            for name in REPLACEMENT_ASSERTIONS
        },
        **{
            name: True
            for name in FENCING_ASSERTIONS
        },
    }

    values.update(replacement_changes or {})

    evidence = ReplacementEvidence(**values)

    return (
        active,
        standby,
        failure_evidence,
        active_health,
        standby_health,
        evidence,
    )


def assess(*case, **changes):
    context = {
        "expected_observer_id": "observer",
        "evaluated_at": NOW,
        "max_age": AGE,
    }

    context.update(changes)

    return ReplacementSafeguardService.assess(
        *case,
        **context,
    )


@pytest.fixture
def case():
    return make_case()


def test_consistent_replacement(case):
    result = assess(*case)

    assert result.state is State.EVIDENCE_CONSISTENT
    assert result.reasons == ()
    assert result.fencing_required is False


@pytest.mark.parametrize(
    "attribute",
    [
        "operational_evidence_authenticated",
        "operational_eligibility_established",
        "compromise_confirmed",
        "durable_ownership_verified",
        "fencing_execution_verified",
        "fencing_authorized",
        "standby_promotion_authorized",
        "component_mutation_authorized",
        "recovery_authorized",
        "automatic_recovery_authorized",
    ],
)
def test_no_operational_authority(case, attribute):
    assert getattr(assess(*case), attribute) is False


@pytest.mark.parametrize(
    "field,value,reason",
    [
        (
            "formation",
            Formation.SECONDARY,
            "FORMATION_MISMATCH",
        ),
        (
            "layer_id", 2,
            "LAYER_MISMATCH",
        ),
        (
            "function", "different-function",
            "FUNCTION_MISMATCH",
        ),
        (
            "standby_for", "other-active",
            "STANDBY_ASSIGNMENT_MISMATCH",
        ),
        (
            "config_verified", False,
            "STANDBY_CONFIGURATION_UNVERIFIED",
        ),
        (
            "status", ComponentStatus.DEGRADED,
            "STANDBY_NOT_HEALTHY",
        ),
        (
            "status", ComponentStatus.UNAVAILABLE,
            "STANDBY_NOT_HEALTHY",
        ),
        (
            "component_generation", MAX_GENERATION - 1,
            "STANDBY_GENERATION_EXHAUSTION",
        ),
        (
            "component_generation", MAX_GENERATION,
            "STANDBY_GENERATION_EXHAUSTION",
        ),
    ],
)
def test_replacement_boundary(field, value, reason):
    case = make_case(
        standby_changes={field: value}
    )

    result = assess(*case)

    assert result.state is State.BLOCKED
    assert reason in result.reasons


@pytest.mark.parametrize(
    "name",
    REPLACEMENT_ASSERTIONS,
)
@pytest.mark.parametrize(
    "value,expected",
    [
        (True, State.EVIDENCE_CONSISTENT),
        (False, State.BLOCKED),
        (None, State.INDETERMINATE),
    ],
)
def test_replacement_assertions(name, value, expected):
    case = make_case(
        replacement_changes={name: value}
    )

    assert assess(*case).state is expected


@pytest.mark.parametrize(
    "status",
    [
        ComponentStatus.COMPROMISED,
        ComponentStatus.FENCED,
    ],
)
@pytest.mark.parametrize(
    "name",
    FENCING_ASSERTIONS,
)
@pytest.mark.parametrize(
    "value,expected",
    [
        (True, State.EVIDENCE_CONSISTENT),
        (False, State.BLOCKED),
        (None, State.INDETERMINATE),
    ],
)
def test_fencing_required(status, name, value, expected):
    case = make_case(
        status,
        replacement_changes={name: value},
    )

    result = assess(*case)

    assert result.state is expected
    assert result.fencing_required is True
    assert result.fencing_authorized is False


@pytest.mark.parametrize("name", FENCING_ASSERTIONS)
def test_unavailability_fencing_unknown(name):
    case = make_case(
        replacement_changes={name: None},
    )

    result = assess(*case)

    assert result.state is State.EVIDENCE_CONSISTENT
    assert result.fencing_required is False


@pytest.mark.parametrize("name", FENCING_ASSERTIONS)
def test_conflicting_fencing_assertion(name):
    case = make_case(
        replacement_changes={name: False},
    )

    assert assess(*case).state is State.BLOCKED


@pytest.mark.parametrize(
    "name",
    [
        *REPLACEMENT_ASSERTIONS,
        *FENCING_ASSERTIONS,
    ],
)
@pytest.mark.parametrize("value", [0, 1, "true", [], {}])
def test_assertion_type_rejection(case, name, value):
    with pytest.raises((TypeError, ValueError)):
        replace(case[-1], **{name: value})


@pytest.mark.parametrize(
    "name,value",
    [
        ("active_fingerprint", "d" * 64),
        ("standby_fingerprint", "d" * 64),
        ("failure_assessment_id", "d" * 64),
        ("standby_health_assessment_id", "d" * 64),
        ("observer_id", "other-observer"),
    ],
)
def test_evidence_binding(name, value):
    case = make_case(
        replacement_changes={name: value}
    )

    assert assess(*case).state is State.BLOCKED


@pytest.mark.parametrize(
    "state,expected",
    [
        (HealthState.HEALTHY, State.EVIDENCE_CONSISTENT),
        (HealthState.DEGRADED, State.BLOCKED),
        (HealthState.UNAVAILABLE, State.BLOCKED),
        (
            HealthState.INDETERMINATE,
            State.INDETERMINATE,
        ),
    ],
)
def test_standby_health_state(state, expected):
    case = make_case(
        health_changes={"state": state}
    )

    assert assess(*case).state is expected


@pytest.mark.parametrize("count", [0, 1, 2])
def test_incomplete_standby_health(count):
    case = make_case(
        health_changes={
            "domains": tuple(HealthDomain)[:count]
        }
    )

    assert assess(*case).state is State.INDETERMINATE


def test_standby_observer_mismatch():
    case = make_case(
        health_changes={"observer": "other"}
    )

    assert assess(*case).state is State.BLOCKED


def test_standby_old_observations():
    case = make_case(
        health_changes={
            "observed_at":
                NOW-AGE-timedelta(seconds=1)
        }
    )

    assert assess(*case).state is State.INDETERMINATE


def test_standby_stale_assessment():
    old = NOW-AGE-timedelta(seconds=1)

    case = make_case(
        health_changes={
            "observed_at": old,
            "evaluated_at": old,
        }
    )

    assert assess(*case).state is State.BLOCKED


def test_standby_future_assessment():
    case = make_case(
        health_changes={
            "evaluated_at":
                NOW+timedelta(seconds=1)
        }
    )

    assert assess(*case).state is State.BLOCKED


@pytest.mark.parametrize(
    "delta,expected",
    [
        (timedelta(0), State.EVIDENCE_CONSISTENT),
        (AGE, State.EVIDENCE_CONSISTENT),
        (
            AGE+timedelta(microseconds=1),
            State.BLOCKED,
        ),
        (
            -timedelta(microseconds=1),
            State.BLOCKED,
        ),
    ],
)
def test_evaluation_freshness(delta, expected):
    evaluated_at = NOW + delta

    case = make_case(evaluated_at=evaluated_at)

    assert assess(
        *case,
        evaluated_at=evaluated_at,
    ).state is expected


def test_replacement_evidence_predates_failure():
    case = make_case(
        replacement_changes={
            "observed_at": NOW-timedelta(seconds=1)
        }
    )

    result = assess(*case)

    assert result.state is State.BLOCKED
    assert "FAILURE_EVIDENCE_ORDER_MISMATCH" in result.reasons


@pytest.mark.parametrize("position", [4, 5])
def test_missing_replacement_information(case, position):
    arguments = list(case)
    arguments[position] = None

    assert assess(
        *arguments
    ).state is State.INDETERMINATE


def test_active_failure_conflict():
    case = make_case(
        failure_changes={
            "source_identity_consistent": False
        }
    )

    result = assess(*case)

    assert result.state is State.BLOCKED
    assert "ACTIVE_FAILURE_BLOCKED" in result.reasons


def test_active_failure_inconclusive():
    case = make_case(
        failure_changes={
            "source_identity_consistent": None
        }
    )

    result = assess(*case)

    assert result.state is State.INDETERMINATE
    assert "ACTIVE_FAILURE_INDETERMINATE" in result.reasons


@pytest.mark.parametrize(
    "name,value",
    [
        ("active_fingerprint", "invalid"),
        ("standby_fingerprint", "A" * 64),
        ("failure_assessment_id", ""),
        ("standby_health_assessment_id", None),
        ("observer_id", " observer"),
        ("record_digest", "invalid"),
        ("observed_at", datetime(2026, 1, 1)),
        ("observed_at", "2026-01-01"),
    ],
)
def test_invalid_evidence_fields(case, name, value):
    with pytest.raises((TypeError, ValueError)):
        replace(case[-1], **{name: value})


@pytest.mark.parametrize(
    "position",
    [0, 1, 2, 3, 4, 5],
)
def test_invalid_argument_types(case, position):
    arguments = list(case)
    arguments[position] = {}

    with pytest.raises((TypeError, ValueError)):
        assess(*arguments)


def test_snapshot_mutation_rejected(case):
    active, standby, *remaining = case

    standby = replace(
        standby,
        component_generation=21,
    )

    result = assess(active, standby, *remaining)

    assert result.state is State.BLOCKED
    assert "STANDBY_SNAPSHOT_MISMATCH" in result.reasons


def test_component_snapshots_unchanged(case):
    before_active = replace(case[0])
    before_standby = replace(case[1])

    assess(*case)

    assert case[0] == before_active
    assert case[1] == before_standby


def test_evidence_immutable(case):
    with pytest.raises(FrozenInstanceError):
        case[-1].observer_id = "modified"


def test_assessment_immutable(case):
    result = assess(*case)

    with pytest.raises(FrozenInstanceError):
        result.state = State.BLOCKED


def test_detached_payload(case):
    evidence = case[-1]
    original = evidence.evidence_id

    payload = evidence.payload()
    payload["observer_id"] = "changed"

    assert evidence.evidence_id == original


def test_deterministic_assessment(case):
    first = assess(*case)
    second = assess(*case)

    assert first == second
    assert first.assessment_id == second.assessment_id


def test_blocked_precedes_indeterminate():
    case = make_case(
        replacement_changes={
            "observer_id": "other",
            "ownership_clear_reported": None,
        }
    )

    result = assess(*case)

    assert result.state is State.BLOCKED
    assert "REPLACEMENT_OBSERVER_MISMATCH" in result.reasons


def test_utc_equivalence(case):
    evidence = case[-1]

    changed = replace(
        evidence,
        observed_at=NOW.astimezone(
            timezone(timedelta(hours=5, minutes=30))
        ),
    )

    assert changed.evidence_id == evidence.evidence_id
