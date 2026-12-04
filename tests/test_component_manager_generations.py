"""Permanent ComponentManager generation and trust safeguards."""

from dataclasses import replace

import pytest

from backend.app.core.component_manager import (
    ComponentManager,
    ComponentRole,
    ComponentStatus,
    Formation,
    SecurityComponent,
)

from backend.app.core.event_store import EventStore


MAX = (1 << 63) - 1

STATUSES = tuple(ComponentStatus)

UNSAFE_STATUSES = {
    ComponentStatus.SUSPECTED_COMPROMISE,
    ComponentStatus.COMPROMISED,
    ComponentStatus.FENCED,
}

# Independent expected transition policy.
# Do not derive expected results from production validation.

ALLOWED_TRANSITIONS = {
    ComponentStatus.HEALTHY: set(STATUSES),
    ComponentStatus.DEGRADED: set(STATUSES),
    ComponentStatus.UNAVAILABLE: set(STATUSES),
    ComponentStatus.SUSPECTED_COMPROMISE: {
        ComponentStatus.SUSPECTED_COMPROMISE,
        ComponentStatus.COMPROMISED,
        ComponentStatus.FENCED,
    },
    ComponentStatus.COMPROMISED: {
        ComponentStatus.COMPROMISED,
        ComponentStatus.FENCED,
    },
    ComponentStatus.FENCED: {
        ComponentStatus.FENCED,
    },
}


@pytest.fixture(params=tuple(Formation))
def formation(request):
    return request.param


@pytest.fixture(params=tuple(ComponentRole))
def role(request):
    return request.param


@pytest.fixture(
    params=(
        pytest.param(False, id="memory"),
        pytest.param(True, id="durable"),
    ),
)
def durable(request):
    return request.param


def make_manager(
    tmp_path,
    formation,
    role,
    durable,
    initial_status=ComponentStatus.HEALTHY,
):

    store = (
        EventStore(tmp_path / "manager-generations.sqlite3")
        if durable
        else None
    )

    manager = ComponentManager(event_store=store)

    active_id = f"{formation.value}-active"

    standby_id = f"{formation.value}-standby"

    for current_role, component_id in (
        (ComponentRole.ACTIVE, active_id),
        (ComponentRole.STANDBY, standby_id),
    ):

        status = (
            initial_status
            if current_role is role
            else ComponentStatus.HEALTHY
        )

        manager.register(
            SecurityComponent(
                component_id=component_id,
                layer_id=1,
                formation=formation,
                function="external_perimeter_defense",
                role=current_role,
                status=status,
                standby_for=(
                    active_id
                    if current_role is ComponentRole.STANDBY
                    else None
                ),
                config_verified=status not in UNSAFE_STATUSES,
                component_generation=0,
            )
        )

    subject_id = (
        active_id
        if role is ComponentRole.ACTIVE
        else standby_id
    )

    other_id = (
        standby_id
        if role is ComponentRole.ACTIVE
        else active_id
    )

    return manager, store, subject_id, other_id


def live_snapshot(manager):

    return {
        component_id: manager.get_component_snapshot(component_id)
        for component_id in manager.components
    }


def durable_snapshot(store):

    if store is None:
        return None

    return (
        store.get_components(),
        store.get_recovery_records(),
    )


def assert_durable_matches(
    store,
    component,
    tmp_path,
):

    if store is None:
        return

    rows = store.get_components(component.component_id)

    assert len(rows) == 1

    row = rows[0]

    assert row["component_id"] == component.component_id

    assert row["layer_id"] == component.layer_id

    assert row["formation"] == component.formation.value

    assert row["function"] == component.function

    assert row["role"] == component.role.value

    assert row["status"] == component.status.value

    assert row["standby_for"] == component.standby_for

    assert row["config_verified"] is component.config_verified

    assert row["component_generation"] == (
        component.component_generation
    )

    reopened = EventStore(
        tmp_path / "manager-generations.sqlite3"
    )

    assert durable_snapshot(reopened) == durable_snapshot(store)


def assert_rejected_without_mutation(
    manager,
    store,
    operation,
    *,
    error=ValueError,
    match=None,
):

    live_before = live_snapshot(manager)

    durable_before = durable_snapshot(store)

    with pytest.raises(error, match=match):

        operation()

    assert live_snapshot(manager) == live_before

    assert durable_snapshot(store) == durable_before


# ==============================================
# 2. COMPLETE STATUS TRANSITION MATRIX
# ==============================================

@pytest.mark.parametrize("initial_status", STATUSES)
@pytest.mark.parametrize("new_status", STATUSES)
def test_manager_status_transition_matrix(
    tmp_path,
    formation,
    role,
    durable,
    initial_status,
    new_status,
):

    manager, store, subject_id, other_id = make_manager(
        tmp_path,
        formation,
        role,
        durable,
        initial_status,
    )

    before = manager.get_component_snapshot(subject_id)

    other_before = manager.get_component_snapshot(other_id)

    durable_before = durable_snapshot(store)

    assert before.component_generation == 0

    assert before.status is initial_status

    permitted = (
        new_status in ALLOWED_TRANSITIONS[initial_status]
    )

    if not permitted:

        assert_rejected_without_mutation(
            manager,
            store,
            lambda: manager.update_component_status(
                subject_id,
                new_status,
                expected_generation=0,
            ),
        )

        return

    result = manager.update_component_status(
        subject_id,
        new_status,
        expected_generation=0,
    )

    expected_trust = (
        before.config_verified
        and new_status not in UNSAFE_STATUSES
    )

    state_changed = (
        initial_status is not new_status
        or before.config_verified is not expected_trust
    )

    expected = replace(
        before,
        status=new_status,
        config_verified=expected_trust,
        component_generation=int(state_changed),
    )

    assert result == expected

    assert manager.get_component_snapshot(subject_id) == expected

    assert manager.get_component_snapshot(other_id) == other_before

    assert before.component_generation == 0

    assert before.status is initial_status

    if not state_changed:

        assert durable_snapshot(store) == durable_before

    assert_durable_matches(
        store,
        expected,
        tmp_path,
    )


# ==============================================
# 3. FORCED TRUST INVALIDATION
# ==============================================

def test_manager_repeated_trust_invalidation(
    tmp_path,
    formation,
    role,
    durable,
):

    manager, store, subject_id, other_id = make_manager(
        tmp_path,
        formation,
        role,
        durable,
    )

    initial = manager.get_component_snapshot(subject_id)

    other_before = manager.get_component_snapshot(other_id)

    assert initial.config_verified is True

    first = manager.invalidate_component_trust(
        subject_id,
        expected_generation=0,
    )

    assert first == replace(
        initial,
        config_verified=False,
        component_generation=1,
    )

    second = manager.invalidate_component_trust(
        subject_id,
        expected_generation=1,
    )

    assert second == replace(
        first,
        component_generation=2,
    )

    # Repeated invalidation must advance even when trust
    # is already false.

    assert second.config_verified is False

    assert second.status is ComponentStatus.HEALTHY

    before_noop = durable_snapshot(store)

    noop = manager.update_component_status(
        subject_id,
        ComponentStatus.HEALTHY,
        expected_generation=2,
    )

    assert noop == second

    assert durable_snapshot(store) == before_noop

    assert manager.get_component_snapshot(other_id) == other_before

    assert_durable_matches(
        store,
        second,
        tmp_path,
    )


# ==============================================
# 4. STALE AND FUTURE GENERATION REJECTION
# ==============================================

@pytest.mark.parametrize("expected_generation", (0, 2))
def test_manager_rejects_incorrect_generation(
    tmp_path,
    formation,
    role,
    durable,
    expected_generation,
):

    manager, store, subject_id, _ = make_manager(
        tmp_path,
        formation,
        role,
        durable,
    )

    current = manager.update_component_status(
        subject_id,
        ComponentStatus.DEGRADED,
        expected_generation=0,
    )

    assert current.component_generation == 1

    # Stale requests must be rejected even if they
    # would otherwise represent a no-op.

    assert_rejected_without_mutation(
        manager,
        store,
        lambda: manager.update_component_status(
            subject_id,
            ComponentStatus.DEGRADED,
            expected_generation=expected_generation,
        ),
    )

    assert_rejected_without_mutation(
        manager,
        store,
        lambda: manager.invalidate_component_trust(
            subject_id,
            expected_generation=expected_generation,
        ),
    )

    assert manager.get_component_snapshot(subject_id) == current


# ==============================================
# 5. INVALID GENERATION INPUTS
# ==============================================

@pytest.mark.parametrize(
    "generation",
    (
        pytest.param(-1, id="negative"),
        pytest.param(MAX + 1, id="overflow"),
        pytest.param(True, id="boolean"),
        pytest.param(1.0, id="float"),
        pytest.param("0", id="numeric-string"),
        pytest.param(None, id="null"),
    ),
)
def test_manager_rejects_invalid_generation(
    tmp_path,
    formation,
    role,
    durable,
    generation,
):

    manager, store, subject_id, _ = make_manager(
        tmp_path,
        formation,
        role,
        durable,
    )

    assert_rejected_without_mutation(
        manager,
        store,
        lambda: manager.update_component_status(
            subject_id,
            ComponentStatus.DEGRADED,
            expected_generation=generation,
        ),
    )

    assert_rejected_without_mutation(
        manager,
        store,
        lambda: manager.invalidate_component_trust(
            subject_id,
            expected_generation=generation,
        ),
    )


# ==============================================
# 6. DETACHED SNAPSHOT AND RESULT ISOLATION
# ==============================================

def test_manager_returns_detached_snapshots_and_results(
    tmp_path,
    formation,
    role,
    durable,
):

    manager, store, subject_id, _ = make_manager(
        tmp_path,
        formation,
        role,
        durable,
    )

    initial = manager.get_component_snapshot(subject_id)

    before = live_snapshot(manager)

    durable_before = durable_snapshot(store)

    detached = manager.get_component_snapshot(subject_id)

    assert detached is not initial

    detached.component_generation = 999

    detached.config_verified = False

    detached.status = ComponentStatus.COMPROMISED

    assert live_snapshot(manager) == before

    assert durable_snapshot(store) == durable_before

    result = manager.update_component_status(
        subject_id,
        ComponentStatus.DEGRADED,
        expected_generation=0,
    )

    committed = replace(result)

    committed_live = live_snapshot(manager)

    committed_durable = durable_snapshot(store)

    result.component_generation = 999

    result.config_verified = False

    result.status = ComponentStatus.FENCED

    assert live_snapshot(manager) == committed_live

    assert durable_snapshot(store) == committed_durable

    assert manager.get_component_snapshot(subject_id) == committed

    assert_durable_matches(
        store,
        committed,
        tmp_path,
    )


# ==============================================
# 7. PERSISTENCE FAILURE AND PUBLICATION SAFETY
# ==============================================

@pytest.mark.parametrize(
    "failure_mode",
    ("false-return", "exception"),
)
def test_manager_does_not_publish_failed_persistence(
    tmp_path,
    formation,
    role,
    failure_mode,
    monkeypatch,
):

    manager, store, subject_id, _ = make_manager(
        tmp_path,
        formation,
        role,
        True,
    )

    assert store is not None

    initial = manager.get_component_snapshot(subject_id)

    original_method = store.store_component

    calls = []

    def failed_persistence(candidate, **kwargs):

        calls.append((replace(candidate), dict(kwargs)))

        assert candidate.component_id == subject_id

        assert candidate.component_generation == 0

        assert candidate.status is ComponentStatus.DEGRADED

        assert kwargs["expected_snapshot"] == initial

        assert kwargs["require_existing"] is True

        assert kwargs["allow_update"] is True

        if failure_mode == "exception":

            raise RuntimeError(
                "Injected persistence failure"
            )

        return False

    monkeypatch.setattr(
        store,
        "store_component",
        failed_persistence,
    )

    message = (
        "Injected persistence failure"
        if failure_mode == "exception"
        else "could not be persisted"
    )

    assert_rejected_without_mutation(
        manager,
        store,
        lambda: manager.update_component_status(
            subject_id,
            ComponentStatus.DEGRADED,
            expected_generation=0,
        ),
        error=RuntimeError,
        match=message,
    )

    assert len(calls) == 1

    assert manager.get_component_snapshot(subject_id) == initial

    # Restore the actual persistence interface and verify
    # that a subsequent explicit request can succeed.

    monkeypatch.setattr(
        store,
        "store_component",
        original_method,
    )

    result = manager.update_component_status(
        subject_id,
        ComponentStatus.DEGRADED,
        expected_generation=0,
    )

    assert result.component_generation == 1

    assert result.config_verified is True

    assert_durable_matches(
        store,
        result,
        tmp_path,
    )
