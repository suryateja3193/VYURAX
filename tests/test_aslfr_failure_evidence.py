from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone

import pytest

from backend.app.core.component_manager import (
    ComponentRole,
    ComponentStatus,
    Formation,
    SecurityComponent,
)
from backend.app.core.health_integration import (
    IntegratedHealthAssessment,
)
from backend.app.models.health_models import (
    HealthDomain,
    HealthObservation,
    HealthState,
)
from backend.app.core.aslfr_failure_evidence import (
    FailureKind,
    RecoveryFailureEvidence,
    RecoveryEligibilityState as State,
    RecoveryEligibilityService,
    REQUIRED_ASSERTIONS,
    component_snapshot_fingerprint,
)


NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
AGE = timedelta(minutes=5)
MAX_GENERATION = 2**63 - 1


def make_component(
    *,
    status=ComponentStatus.UNAVAILABLE,
    generation=10,
):
    return SecurityComponent(
        component_id="L1-PRIMARY-ACTIVE",
        formation=Formation.PRIMARY,
        layer_id=1,
        function="perimeter",
        role=ComponentRole.ACTIVE,
        status=status,
        standby_for=None,
        config_verified=False,
        component_generation=generation,
    )


def make_health(
    *,
    component_id="L1-PRIMARY-ACTIVE",
    observer_id="observer",
    state=HealthState.UNAVAILABLE,
    observed_at=NOW,
    evaluated_at=NOW,
    domains=tuple(HealthDomain),
):
    observations = tuple(
        HealthObservation(
            component_id=component_id,
            domain=domain,
            state=(
                state if index == 0
                else HealthState.HEALTHY
            ),
            observer_id=observer_id,
            observed_at=observed_at,
            evidence_digest="a" * 64,
        )
        for index, domain in enumerate(domains)
    )

    return IntegratedHealthAssessment(
        component_id=component_id,
        evaluated_at=evaluated_at,
        max_age=AGE,
        observations=observations,
    )


def make_evidence(component, health, **changes):
    values = {
        "component_id": component.component_id,
        "formation": component.formation.value,
        "layer_id": component.layer_id,
        "component_generation":
            component.component_generation,
        "component_fingerprint":
            component_snapshot_fingerprint(component),
        "observer_id": "observer",
        "observed_at": NOW,
        "failure_kind": FailureKind.UNAVAILABILITY,
        "record_digest": "b" * 64,
        "health_assessment_id": (
            health.assessment_id if health else None
        ),
        **{
            name: True
            for name in REQUIRED_ASSERTIONS
        },
    }

    values.update(changes)

    return RecoveryFailureEvidence(**values)


def assess(component, evidence, health, **changes):
    context = {
        "expected_observer_id": "observer",
        "evaluated_at": NOW,
        "max_age": AGE,
    }

    context.update(changes)

    return RecoveryEligibilityService.assess(
        component, evidence, health, **context,
    )


@pytest.fixture
def case():
    component = make_component()
    health = make_health()
    evidence = make_evidence(component, health)

    return component, evidence, health


def test_consistent_unavailability(case):
    result = assess(*case)

    assert result.state is State.EVIDENCE_CONSISTENT
    assert result.reasons == ()


@pytest.mark.parametrize(
    "attribute",
    [
        "operational_evidence_authenticated",
        "compromise_confirmed",
        "recovery_authorized",
        "automatic_recovery_authorized",
        "component_mutation_authorized",
        "fencing_authorized",
        "standby_promotion_authorized",
        "operational_eligibility_established",
    ],
)
def test_no_authority(case, attribute):
    assert getattr(assess(*case), attribute) is False


@pytest.mark.parametrize(
    "name,value",
    [
        ("component_id", "other"),
        ("formation", "secondary"),
        ("component_generation", 9),
        ("component_generation", 11),
        ("component_fingerprint", "c" * 64),
        ("observer_id", "other"),
        ("health_assessment_id", "d" * 64),
    ],
)
def test_identity_mismatch(case, name, value):
    component, evidence, health = case

    changed = replace(evidence, **{name: value})

    assert assess(
        component, changed, health
    ).state is State.BLOCKED


@pytest.mark.parametrize("name", REQUIRED_ASSERTIONS)
@pytest.mark.parametrize(
    "value,expected",
    [
        (False, State.BLOCKED),
        (None, State.INDETERMINATE),
        (True, State.EVIDENCE_CONSISTENT),
    ],
)
def test_evidence_assertions(case, name, value, expected):
    component, evidence, health = case

    changed = replace(evidence, **{name: value})

    assert assess(
        component, changed, health
    ).state is expected


@pytest.mark.parametrize("name", REQUIRED_ASSERTIONS)
@pytest.mark.parametrize("value", [0, 1, "true", [], {}])
def test_invalid_assertion_types(case, name, value):
    with pytest.raises((TypeError, ValueError)):
        replace(case[1], **{name: value})


@pytest.mark.parametrize(
    "status",
    [
        ComponentStatus.HEALTHY,
        ComponentStatus.DEGRADED,
        ComponentStatus.SUSPECTED_COMPROMISE,
    ],
)
def test_status_ineligible(status):
    component = make_component(status=status)
    health = make_health()
    evidence = make_evidence(component, health)

    assert assess(
        component, evidence, health
    ).state is State.BLOCKED


@pytest.mark.parametrize(
    "status",
    [
        ComponentStatus.COMPROMISED,
        ComponentStatus.FENCED,
    ],
)
@pytest.mark.parametrize(
    "assertion,expected",
    [
        (True, State.EVIDENCE_CONSISTENT),
        (False, State.BLOCKED),
        (None, State.INDETERMINATE),
    ],
)
def test_compromise_evidence(status, assertion, expected):
    component = make_component(status=status)
    health = make_health(state=HealthState.HEALTHY)

    evidence = make_evidence(
        component,
        health,
        failure_kind=FailureKind.CONFIRMED_COMPROMISE,
        compromise_evidence_consistent=assertion,
    )

    result = assess(component, evidence, health)

    assert result.state is expected
    assert result.compromise_confirmed is False
    assert result.fencing_authorized is False


@pytest.mark.parametrize(
    "status",
    [
        ComponentStatus.COMPROMISED,
        ComponentStatus.FENCED,
    ],
)
def test_unavailability_cannot_substitute_for_compromise(status):
    component = make_component(status=status)
    health = make_health()
    evidence = make_evidence(component, health)

    assert assess(
        component, evidence, health
    ).state is State.BLOCKED


def test_compromise_assertion_not_allowed_for_unavailability(case):
    with pytest.raises(ValueError):
        replace(
            case[1],
            compromise_evidence_consistent=True,
        )


@pytest.mark.parametrize(
    "delta,expected",
    [
        (timedelta(0), State.EVIDENCE_CONSISTENT),
        (AGE, State.EVIDENCE_CONSISTENT),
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
def test_freshness_boundary(case, delta, expected):
    assert assess(
        *case,
        evaluated_at=NOW + delta,
    ).state is expected


@pytest.mark.parametrize(
    "age",
    [
        timedelta(0),
        timedelta(seconds=-1),
        AGE + timedelta(microseconds=1),
        5,
        True,
        None,
        "300",
    ],
)
def test_invalid_max_age(case, age):
    with pytest.raises((TypeError, ValueError)):
        assess(*case, max_age=age)


@pytest.mark.parametrize(
    "state,expected",
    [
        (HealthState.HEALTHY, State.BLOCKED),
        (HealthState.DEGRADED, State.INDETERMINATE),
        (HealthState.INDETERMINATE, State.INDETERMINATE),
        (HealthState.UNAVAILABLE, State.EVIDENCE_CONSISTENT),
    ],
)
def test_health_consistency(state, expected):
    component = make_component()
    health = make_health(state=state)
    evidence = make_evidence(component, health)

    assert assess(
        component, evidence, health
    ).state is expected


@pytest.mark.parametrize("missing", ["failure", "health", "both"])
def test_missing_evidence(case, missing):
    component, evidence, health = case

    if missing in ("failure", "both"):
        evidence = None

    if missing in ("health", "both"):
        health = None

    assert assess(
        component, evidence, health
    ).state is State.INDETERMINATE


def test_missing_health_binding(case):
    component, evidence, health = case

    evidence = replace(
        evidence,
        health_assessment_id=None,
    )

    assert assess(
        component, evidence, health
    ).state is State.INDETERMINATE


def test_health_observer_mismatch():
    component = make_component()
    health = make_health(observer_id="other")
    evidence = make_evidence(component, health)

    assert assess(
        component, evidence, health
    ).state is State.BLOCKED


def test_health_component_mismatch():
    component = make_component()
    health = make_health(component_id="other")
    evidence = make_evidence(component, health)

    assert assess(
        component, evidence, health
    ).state is State.BLOCKED


@pytest.mark.parametrize("count", [0, 1, 2])
def test_incomplete_health(count):
    component = make_component()

    health = make_health(
        domains=tuple(HealthDomain)[:count],
    )

    evidence = make_evidence(component, health)

    assert assess(
        component, evidence, health
    ).state is State.INDETERMINATE


def test_old_health_observations():
    component = make_component()

    health = make_health(
        observed_at=NOW-AGE-timedelta(seconds=1),
    )

    evidence = make_evidence(component, health)

    assert assess(
        component, evidence, health
    ).state is State.INDETERMINATE


def test_future_health_assessment():
    component = make_component()

    health = make_health(
        evaluated_at=NOW+timedelta(seconds=1),
    )

    evidence = make_evidence(component, health)

    assert assess(
        component, evidence, health
    ).state is State.BLOCKED


def test_stale_health_assessment():
    component = make_component()

    health = make_health(
        observed_at=NOW-AGE-timedelta(seconds=1),
        evaluated_at=NOW-AGE-timedelta(seconds=1),
    )

    evidence = make_evidence(component, health)

    assert assess(
        component, evidence, health
    ).state is State.BLOCKED


def test_generation_exhausted():
    component = make_component(
        generation=MAX_GENERATION,
    )

    health = make_health()
    evidence = make_evidence(component, health)

    assert assess(
        component, evidence, health
    ).state is State.BLOCKED


@pytest.mark.parametrize(
    "field,value",
    [
        ("component_id", ""),
        ("component_id", " component"),
        ("observer_id", ""),
        ("formation", "unknown"),
        ("formation", None),
        ("layer_id", 2),
        ("layer_id", True),
        ("component_generation", -1),
        ("component_generation", MAX_GENERATION + 1),
        ("component_generation", True),
        ("component_fingerprint", "invalid"),
        ("record_digest", "A" * 64),
        ("health_assessment_id", "invalid"),
        ("failure_kind", "UNAVAILABILITY"),
        ("observed_at", datetime(2026, 1, 1)),
        ("observed_at", "2026-01-01"),
    ],
)
def test_invalid_evidence_fields(case, field, value):
    with pytest.raises((TypeError, ValueError)):
        replace(case[1], **{field: value})


def test_failure_evidence_immutable(case):
    with pytest.raises(FrozenInstanceError):
        case[1].observer_id = "changed"


def test_result_immutable(case):
    result = assess(*case)

    with pytest.raises(FrozenInstanceError):
        result.state = State.BLOCKED


def test_payload_detached(case):
    evidence = case[1]
    original = evidence.evidence_id

    payload = evidence.payload()
    payload["observer_id"] = "changed"

    assert evidence.evidence_id == original


def test_deterministic_assessment(case):
    first = assess(*case)
    second = assess(*case)

    assert first == second
    assert first.assessment_id == second.assessment_id


def test_component_not_modified(case):
    component, evidence, health = case
    before = replace(component)

    assess(component, evidence, health)

    assert component == before


def test_generation_changes_snapshot_fingerprint(case):
    component = case[0]

    changed = replace(
        component,
        component_generation=11,
    )

    assert (
        component_snapshot_fingerprint(component)
        != component_snapshot_fingerprint(changed)
    )


def test_evaluation_time_changes_assessment_id(case):
    first = assess(*case)

    second = assess(
        *case,
        evaluated_at=NOW+timedelta(seconds=1),
    )

    assert first.assessment_id != second.assessment_id


def test_blocked_precedes_missing(case):
    component, evidence, health = case

    changed = replace(
        evidence,
        observer_id="other",
        failure_independently_corroborated=None,
    )

    result = assess(component, changed, health)

    assert result.state is State.BLOCKED
    assert "OBSERVER_MISMATCH" in result.reasons


@pytest.mark.parametrize(
    "position,value",
    [
        (0, None),
        (0, {}),
        (1, {}),
        (1, True),
        (2, {}),
        (2, True),
    ],
)
def test_invalid_input_types(case, position, value):
    arguments = list(case)
    arguments[position] = value

    with pytest.raises((TypeError, ValueError)):
        assess(*arguments)


def test_equivalent_utc_timestamp(case):
    evidence = case[1]

    equivalent = replace(
        evidence,
        observed_at=NOW.astimezone(
            timezone(timedelta(hours=5, minutes=30))
        ),
    )

    assert equivalent.evidence_id == evidence.evidence_id


def test_snapshot_mutation_invalidates_evidence(case):
    component, evidence, health = case

    changed = replace(
        component,
        function="different-perimeter-function",
    )

    result = assess(changed, evidence, health)

    assert result.state is State.BLOCKED
    assert "SNAPSHOT_MISMATCH" in result.reasons
