"""Permanent generation-aware ASLFR recovery regression tests."""

from dataclasses import replace

import pytest

from backend.app.core.aslfr_engine import ASLFREngine

from backend.app.core.component_manager import (
    ComponentManager,
    ComponentRole,
    ComponentStatus,
    Formation,
    SecurityComponent,
)

from backend.app.core.event_store import EventStore


SOURCE_STATUSES = (
    ComponentStatus.UNAVAILABLE,
    ComponentStatus.COMPROMISED,
    ComponentStatus.FENCED,
)


@pytest.fixture(params=tuple(Formation))
def formation(request):
    return request.param


@pytest.fixture(
    params=(
        pytest.param(False, id="memory"),
        pytest.param(True, id="durable"),
    ),
)
def durable(request):
    return request.param


def make_recovery(
    tmp_path,
    formation,
    durable,
    *,
    source_status=ComponentStatus.UNAVAILABLE,
    standby_status=ComponentStatus.HEALTHY,
    standby_verified=True,
):

    store = (
        EventStore(tmp_path / "aslfr-generations.sqlite3")
        if durable
        else None
    )

    manager = ComponentManager(event_store=store)

    active_id = f"{formation.value}-active"

    standby_id = f"{formation.value}-standby"

    manager.register(
        SecurityComponent(
            component_id=active_id,
            layer_id=1,
            formation=formation,
            function="external_perimeter_defense",
            role=ComponentRole.ACTIVE,
            status=source_status,
            config_verified=(
                source_status is ComponentStatus.UNAVAILABLE
            ),
            component_generation=0,
        )
    )

    manager.register(
        SecurityComponent(
            component_id=standby_id,
            layer_id=1,
            formation=formation,
            function="external_perimeter_defense",
            role=ComponentRole.STANDBY,
            status=standby_status,
            standby_for=active_id,
            config_verified=standby_verified,
            component_generation=0,
        )
    )

    engine = ASLFREngine(manager)

    return manager, store, engine, active_id, standby_id


def capture_pair(manager, active_id, standby_id):

    return (
        manager.get_component_snapshot(active_id),
        manager.get_component_snapshot(standby_id),
    )


def durable_snapshot(store):

    if store is None:
        return None

    return (
        store.get_components(),
        store.get_recovery_records(),
    )


def expected_recovery(active, standby, promote):

    source_status = (
        ComponentStatus.FENCED
        if active.status is ComponentStatus.COMPROMISED
        else active.status
    )

    source_trust = (
        active.config_verified
        if source_status is ComponentStatus.UNAVAILABLE
        else False
    )

    source = replace(
        active,
        status=source_status,
        config_verified=source_trust,
    )

    replacement = replace(standby)

    if promote:

        source = replace(
            source,
            role=ComponentRole.STANDBY,
            standby_for=standby.component_id,
        )

        replacement = replace(
            replacement,
            role=ComponentRole.ACTIVE,
            standby_for=None,
        )

    source = replace(
        source,
        component_generation=(
            active.component_generation
            + int(source != active)
        ),
    )

    replacement = replace(
        replacement,
        component_generation=(
            standby.component_generation
            + int(replacement != standby)
        ),
    )

    return source, replacement


def assert_persisted_pair(store, expected_pair):

    if store is None:
        return

    rows = {
        row["component_id"]: row
        for row in store.get_components()
    }

    assert set(rows) == {
        component.component_id
        for component in expected_pair
    }

    for component in expected_pair:

        expected = {
            "component_id": component.component_id,
            "layer_id": component.layer_id,
            "formation": component.formation.value,
            "function": component.function,
            "role": component.role.value,
            "status": component.status.value,
            "standby_for": component.standby_for,
            "config_verified": component.config_verified,
            "component_generation": component.component_generation,
        }

        actual = rows[component.component_id]

        assert {
            key: actual[key]
            for key in expected
        } == expected


def assert_reopened(store, tmp_path):

    if store is None:
        return

    reopened = EventStore(
        tmp_path / "aslfr-generations.sqlite3"
    )

    assert durable_snapshot(reopened) == durable_snapshot(store)


def assert_journal_state(store, expected_state):

    if store is None:
        return

    records = store.get_recovery_records()

    assert len(records) == 1

    assert records[0]["state"] == expected_state


# ==============================================
# 2. SUCCESSFUL PROMOTION AND CONFIRMED ABORT
# ==============================================

@pytest.mark.parametrize("source_status", SOURCE_STATUSES)
@pytest.mark.parametrize(
    "promote",
    (
        pytest.param(True, id="promotion"),
        pytest.param(False, id="abort"),
    ),
)
def test_generation_aware_recovery_outcome(
    tmp_path,
    formation,
    durable,
    source_status,
    promote,
):

    manager, store, engine, active_id, standby_id = (
        make_recovery(
            tmp_path,
            formation,
            durable,
            source_status=source_status,
        )
    )

    before = capture_pair(
        manager, active_id, standby_id
    )

    expected = expected_recovery(
        *before, promote
    )

    callbacks = []

    def health_check(candidate):

        callbacks.append(replace(candidate))

        # Durable recovery intent must exist before
        # the external verification callback executes.

        if store is not None:

            assert_journal_state(store, "PREPARED")

        return promote

    if promote:

        result = engine.failover(
            active_id,
            health_check=health_check,
        )

        assert result == expected[1]

    else:

        with pytest.raises(
            RuntimeError,
            match="replacement health check failed",
        ):

            engine.failover(
                active_id,
                health_check=health_check,
            )

    assert len(callbacks) == 1

    assert callbacks[0].component_id == standby_id

    assert capture_pair(
        manager, active_id, standby_id
    ) == expected

    assert_persisted_pair(store, expected)

    assert_journal_state(
        store,
        "COMPLETED" if promote else "ABORTED",
    )

    if source_status is ComponentStatus.COMPROMISED:

        assert expected[0].status is ComponentStatus.FENCED

        assert expected[0].config_verified is False

    if promote:

        assert expected[0].component_generation == 1

        assert expected[1].component_generation == 1

        assert expected[1].role is ComponentRole.ACTIVE

        assert expected[1].standby_for is None

        assert expected[0].role is ComponentRole.STANDBY

        assert expected[0].standby_for == standby_id

    else:

        assert expected[0].role is ComponentRole.ACTIVE

        assert expected[1].role is ComponentRole.STANDBY

        assert expected[1].component_generation == 0

        assert expected[0].component_generation == (
            1
            if source_status is ComponentStatus.COMPROMISED
            else 0
        )

    assert before[0].component_generation == 0

    assert before[1].component_generation == 0

    manager.assert_recovery_unrestricted(
        active_id, standby_id
    )

    assert manager._recovery_in_progress is False

    assert_reopened(store, tmp_path)


# ==============================================
# 3. STRICT BOOLEAN VERIFICATION CONTRACT
# ==============================================

@pytest.mark.parametrize(
    "callback_mode",
    (
        "literal-true",
        "literal-false",
        "null",
        "truthy-integer",
        "truthy-string",
        "exception",
    ),
)
def test_recovery_requires_literal_true(
    tmp_path,
    formation,
    durable,
    callback_mode,
):

    manager, store, engine, active_id, standby_id = (
        make_recovery(
            tmp_path,
            formation,
            durable,
        )
    )

    before = capture_pair(
        manager, active_id, standby_id
    )

    callbacks = []

    def health_check(candidate):

        callbacks.append(candidate.component_id)

        if callback_mode == "exception":

            raise RuntimeError(
                "Injected health callback failure"
            )

        return {
            "literal-true": True,
            "literal-false": False,
            "null": None,
            "truthy-integer": 1,
            "truthy-string": "healthy",
        }[callback_mode]

    promote = callback_mode == "literal-true"

    if promote:

        engine.failover(
            active_id,
            health_check=health_check,
        )

    else:

        with pytest.raises(
            RuntimeError,
            match="replacement health check failed",
        ):

            engine.failover(
                active_id,
                health_check=health_check,
            )

    assert callbacks == [standby_id]

    expected = expected_recovery(
        *before, promote
    )

    assert capture_pair(
        manager, active_id, standby_id
    ) == expected

    assert_persisted_pair(store, expected)

    assert_journal_state(
        store,
        "COMPLETED" if promote else "ABORTED",
    )

    assert_reopened(store, tmp_path)


# ==============================================
# 4. DETACHED HEALTH CALLBACK ISOLATION
# ==============================================

@pytest.mark.parametrize("promote", (True, False))
def test_health_callback_cannot_mutate_recovery_candidates(
    tmp_path,
    formation,
    durable,
    promote,
):

    manager, store, engine, active_id, standby_id = (
        make_recovery(
            tmp_path,
            formation,
            durable,
            source_status=ComponentStatus.COMPROMISED,
        )
    )

    before = capture_pair(
        manager, active_id, standby_id
    )

    callback_objects = []

    def health_check(candidate):

        callback_objects.append(candidate)

        candidate.status = ComponentStatus.COMPROMISED

        candidate.config_verified = False

        candidate.component_generation = 999

        candidate.function = "callback-modified-function"

        return promote

    if promote:

        result = engine.failover(
            active_id,
            health_check=health_check,
        )

        # Returned recovery snapshots must also be detached.

        result.component_generation = 888

        result.config_verified = False

    else:

        with pytest.raises(
            RuntimeError,
            match="replacement health check failed",
        ):

            engine.failover(
                active_id,
                health_check=health_check,
            )

    assert len(callback_objects) == 1

    expected = expected_recovery(
        *before, promote
    )

    assert capture_pair(
        manager, active_id, standby_id
    ) == expected

    assert expected[1].status is ComponentStatus.HEALTHY

    assert expected[1].config_verified is True

    assert expected[1].function == (
        "external_perimeter_defense"
    )

    assert_persisted_pair(store, expected)

    assert_journal_state(
        store,
        "COMPLETED" if promote else "ABORTED",
    )

    assert_reopened(store, tmp_path)


# ==============================================
# 5. INELIGIBLE STANDBY REJECTION
# ==============================================

@pytest.mark.parametrize(
    "status,verified",
    (
        pytest.param(
            ComponentStatus.HEALTHY,
            False,
            id="healthy-untrusted",
        ),
        pytest.param(
            ComponentStatus.DEGRADED,
            True,
            id="degraded",
        ),
        pytest.param(
            ComponentStatus.UNAVAILABLE,
            True,
            id="unavailable",
        ),
        pytest.param(
            ComponentStatus.FENCED,
            False,
            id="fenced",
        ),
    ),
)
def test_recovery_rejects_ineligible_standby(
    tmp_path,
    formation,
    durable,
    status,
    verified,
):

    manager, store, engine, active_id, standby_id = (
        make_recovery(
            tmp_path,
            formation,
            durable,
            standby_status=status,
            standby_verified=verified,
        )
    )

    before = capture_pair(
        manager, active_id, standby_id
    )

    persisted_before = durable_snapshot(store)

    callbacks = []

    def health_check(candidate):

        callbacks.append(candidate.component_id)

        return True

    with pytest.raises(
        RuntimeError,
        match="No eligible trusted standby",
    ):

        engine.failover(
            active_id,
            health_check=health_check,
        )

    assert callbacks == []

    assert capture_pair(
        manager, active_id, standby_id
    ) == before

    assert durable_snapshot(store) == persisted_before

    if store is not None:

        assert store.get_recovery_records() == []

    assert manager._recovery_in_progress is False


# ==============================================
# 6. REENTRANT RECOVERY PREVENTION
# ==============================================

def test_manager_rejects_nested_recovery(
    tmp_path,
    formation,
    durable,
):

    manager, store, engine, active_id, standby_id = (
        make_recovery(
            tmp_path,
            formation,
            durable,
        )
    )

    nested_engine = ASLFREngine(manager)

    before = capture_pair(
        manager, active_id, standby_id
    )

    outer_callbacks = []

    nested_callbacks = []

    nested_rejections = []

    def nested_health(candidate):

        nested_callbacks.append(candidate.component_id)

        return True

    def outer_health(candidate):

        outer_callbacks.append(candidate.component_id)

        with pytest.raises(
            RuntimeError,
            match="Reentrant recovery execution",
        ):

            nested_engine.failover(
                active_id,
                health_check=nested_health,
            )

        nested_rejections.append(True)

        return True

    engine.failover(
        active_id,
        health_check=outer_health,
    )

    assert outer_callbacks == [standby_id]

    assert nested_callbacks == []

    assert nested_rejections == [True]

    expected = expected_recovery(
        *before, True
    )

    assert capture_pair(
        manager, active_id, standby_id
    ) == expected

    assert_persisted_pair(store, expected)

    assert_journal_state(store, "COMPLETED")

    assert manager._recovery_in_progress is False

    assert_reopened(store, tmp_path)


# ==============================================
# 7. UNCERTAIN PERSISTENCE OUTCOMES
# ==============================================

@pytest.mark.parametrize("promote", (True, False))
@pytest.mark.parametrize(
    "failure_mode",
    (
        "before-commit",
        "lost-commit-acknowledgment",
    ),
)
def test_uncertain_recovery_does_not_publish_unconfirmed_state(
    tmp_path,
    formation,
    promote,
    failure_mode,
    monkeypatch,
):

    manager, store, engine, active_id, standby_id = (
        make_recovery(
            tmp_path,
            formation,
            True,
            source_status=ComponentStatus.COMPROMISED,
        )
    )

    assert store is not None

    before = capture_pair(
        manager, active_id, standby_id
    )

    durable_before = store.get_components()

    original_transition = store.persist_component_transition

    persistence_calls = []

    health_callbacks = []

    committed_results = []

    def uncertain_transition(*args, **kwargs):

        persistence_calls.append(True)

        if failure_mode == "lost-commit-acknowledgment":

            result = original_transition(
                *args, **kwargs
            )

            assert result is True

            committed_results.append(True)

        raise RuntimeError(
            "Injected recovery persistence uncertainty"
        )

    monkeypatch.setattr(
        store,
        "persist_component_transition",
        uncertain_transition,
    )

    def health_check(candidate):

        health_callbacks.append(candidate.component_id)

        return promote

    with pytest.raises(
        RuntimeError,
        match="(?i)reconciliation",
    ):

        engine.failover(
            active_id,
            health_check=health_check,
        )

    assert persistence_calls == [True]

    assert health_callbacks == [standby_id]

    # No unconfirmed durable result may be published
    # into the local component registry.

    assert capture_pair(
        manager, active_id, standby_id
    ) == before

    # Both components must be restricted locally.

    for component_id in (active_id, standby_id):

        with pytest.raises(PermissionError):

            manager.assert_recovery_unrestricted(
                component_id
            )

    if failure_mode == "before-commit":

        assert committed_results == []

        assert store.get_components() == durable_before

        assert_journal_state(
            store,
            "REQUIRES_RECONCILIATION",
        )

    else:

        assert committed_results == [True]

        expected = expected_recovery(
            *before, promote
        )

        assert_persisted_pair(store, expected)

        # A confirmed terminal durable journal record
        # must not be overwritten by uncertainty handling.

        assert_journal_state(
            store,
            "COMPLETED" if promote else "ABORTED",
        )

    assert manager._recovery_in_progress is False

    # Reopening the database must preserve the
    # actual durable outcome.

    assert_reopened(store, tmp_path)

    # No automatic retry of the uncertain transaction.

    assert len(persistence_calls) == 1
