"""Permanent regression tests for component registry isolation.

These tests protect the supported public ComponentManager
interfaces against accidental mutation of authoritative state.

They do not claim isolation against arbitrary Python code
with access to private implementation attributes.
"""

from itertools import product
from types import MappingProxyType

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


REGISTRY_MODES = tuple(
    product(
        tuple(Formation),
        (False, True),
        (False, True),
    )
)


@pytest.fixture(
    params=REGISTRY_MODES,
    ids=[
        (
            f"{formation.value}-"
            f"{'durable' if durable else 'memory'}-"
            f"{'batch' if batch else 'single'}"
        )
        for formation, durable, batch in REGISTRY_MODES
    ],
)
def registry_fixture(request, tmp_path):

    formation, durable, batch = request.param

    database = tmp_path / "encapsulation.sqlite3"

    store = EventStore(database) if durable else None

    manager = ComponentManager(event_store=store)

    active = SecurityComponent(
        component_id="active",
        layer_id=1,
        formation=formation,
        function="external_perimeter_defense",
        role=ComponentRole.ACTIVE,
        status=ComponentStatus.HEALTHY,
        config_verified=True,
        component_generation=0,
    )

    standby = SecurityComponent(
        component_id="standby",
        layer_id=1,
        formation=formation,
        function="external_perimeter_defense",
        role=ComponentRole.STANDBY,
        status=ComponentStatus.HEALTHY,
        standby_for="active",
        config_verified=True,
        component_generation=0,
    )

    if batch:

        manager.register_many([active, standby])

    else:

        manager.register(active)
        manager.register(standby)

    assert manager.get_component("active") == active
    assert manager.get_component("standby") == standby

    assert manager.get_component("active") is not active
    assert manager.get_component("standby") is not standby

    return manager, store, database, active, standby


def capture_state(manager, store):

    return (
        dict(manager.components),
        store.get_components() if store is not None else None,
        store.get_recovery_records() if store is not None else None,
    )


def assert_state_preserved(fixture, expected):

    manager, store, database, _, _ = fixture

    assert capture_state(manager, store) == expected

    if store is None:

        assert not database.exists()

    else:

        reopened = EventStore(database)

        restored = ComponentManager(
            event_store=reopened
        )

        assert restored.load_persisted_components() == 2

        assert capture_state(
            restored,
            reopened,
        ) == expected


def mutate_detached_component(component):

    """Attempt to change every component state field."""

    component.component_id = "altered-component"

    component.formation = (
        Formation.SECONDARY
        if component.formation is Formation.PRIMARY
        else Formation.PRIMARY
    )

    component.layer_id = 8

    component.function = "altered-function"

    component.role = (
        ComponentRole.STANDBY
        if component.role is ComponentRole.ACTIVE
        else ComponentRole.ACTIVE
    )

    component.status = ComponentStatus.COMPROMISED

    component.standby_for = "unrelated-component"

    component.config_verified = not component.config_verified

    component.component_generation = 999


# ==============================================
# A. DETACHED REFERENCE ISOLATION
# 8 registry modes x 7 reference sources = 56
# ==============================================

@pytest.mark.parametrize(
    "reference_source",
    (
        "registered-active-input",
        "registered-standby-input",
        "active-getter",
        "standby-getter",
        "snapshot-getter",
        "public-mapping-value",
        "authorized-standby",
    ),
)
def test_public_component_references_are_detached(
    registry_fixture,
    reference_source,
):

    manager, store, _, active, standby = registry_fixture

    before = capture_state(manager, store)

    if reference_source == "registered-active-input":

        reference = active

    elif reference_source == "registered-standby-input":

        reference = standby

    elif reference_source == "active-getter":

        reference = manager.get_component("active")

    elif reference_source == "standby-getter":

        reference = manager.get_component("standby")

    elif reference_source == "snapshot-getter":

        reference = manager.get_component_snapshot("active")

    elif reference_source == "public-mapping-value":

        reference = manager.components["standby"]

    else:

        reference = manager.get_authorized_standby("active")

    component_id = reference.component_id

    authoritative = manager.get_component_snapshot(
        component_id
    )

    assert reference == authoritative
    assert reference is not authoritative

    mutate_detached_component(reference)

    assert reference != authoritative

    assert manager.get_component_snapshot(
        component_id
    ) == authoritative

    assert_state_preserved(
        registry_fixture,
        before,
    )


# ==============================================
# B. REGISTRY STRUCTURAL PROTECTION
# 8 registry modes x 3 operations = 24
# ==============================================

@pytest.mark.parametrize(
    "operation",
    ("assignment", "deletion", "update"),
)
def test_public_registry_rejects_structural_mutation(
    registry_fixture,
    operation,
):

    manager, store, _, active, _ = registry_fixture

    before = capture_state(manager, store)

    public = manager.components

    assert isinstance(public, MappingProxyType)

    if operation == "assignment":

        with pytest.raises(TypeError):

            public["active"] = active

    elif operation == "deletion":

        with pytest.raises(TypeError):

            del public["standby"]

    else:

        with pytest.raises(AttributeError):

            public.update({"foreign": active})

    assert set(manager.components) == {
        "active",
        "standby",
    }

    assert_state_preserved(
        registry_fixture,
        before,
    )


# ==============================================
# C. CONTROLLED MUTATION RESULT ISOLATION
# 8 registry modes x 2 mutation APIs = 16
# ==============================================

@pytest.mark.parametrize(
    "operation",
    ("status-update", "trust-invalidation"),
)
def test_controlled_mutation_returns_detached_result(
    registry_fixture,
    operation,
):

    manager, store, _, _, _ = registry_fixture

    historical = manager.get_component_snapshot("active")

    historical_mapping = manager.components

    counterpart = manager.get_component_snapshot("standby")

    assert historical.component_generation == 0
    assert historical.config_verified is True

    if operation == "status-update":

        result = manager.update_component_status(
            "active",
            ComponentStatus.DEGRADED,
            expected_generation=0,
        )

        assert result.status is ComponentStatus.DEGRADED
        assert result.config_verified is True

    else:

        result = manager.invalidate_component_trust(
            "active",
            expected_generation=0,
        )

        assert result.status is ComponentStatus.HEALTHY
        assert result.config_verified is False

    assert result.component_generation == 1

    committed = manager.get_component_snapshot("active")

    assert committed == result
    assert committed is not result

    assert historical.component_generation == 0
    assert historical.status is ComponentStatus.HEALTHY
    assert historical.config_verified is True

    assert historical_mapping["active"] == historical

    assert manager.get_component_snapshot(
        "standby"
    ) == counterpart

    before = capture_state(manager, store)

    mutate_detached_component(result)

    assert_state_preserved(
        registry_fixture,
        before,
    )


# ==============================================
# D. UNAUTHORIZED TRUST RESTORATION PREVENTION
# 8 registry modes x 4 reference sources = 32
# ==============================================

@pytest.mark.parametrize(
    "reference_source",
    (
        "registration-input",
        "component-getter",
        "mapping-value",
        "authorized-standby",
    ),
)
def test_historical_reference_cannot_restore_invalidated_trust(
    registry_fixture,
    reference_source,
):

    manager, store, _, _, standby = registry_fixture

    if reference_source == "registration-input":

        historical = standby

    elif reference_source == "component-getter":

        historical = manager.get_component("standby")

    elif reference_source == "mapping-value":

        historical = manager.components["standby"]

    else:

        historical = manager.get_authorized_standby("active")

    assert historical.config_verified is True
    assert historical.component_generation == 0

    invalidated = manager.invalidate_component_trust(
        "standby",
        expected_generation=0,
    )

    assert invalidated.config_verified is False
    assert invalidated.component_generation == 1
    assert invalidated.status is ComponentStatus.HEALTHY

    before = capture_state(manager, store)

    # Attempt to make a historical detached reference
    # resemble a trusted current-generation component.

    historical.config_verified = True
    historical.component_generation = 1

    # Also attempt restoration through the returned
    # invalidation result and a new public snapshot.

    invalidated.config_verified = True

    fresh_reference = manager.get_component("standby")
    fresh_reference.config_verified = True

    current = manager.get_component_snapshot("standby")

    assert current.config_verified is False
    assert current.component_generation == 1

    with pytest.raises(
        RuntimeError,
        match="(?i)no eligible trusted standby",
    ):

        manager.get_authorized_standby("active")

    assert_state_preserved(
        registry_fixture,
        before,
    )


# ==============================================
# E. ASLFR RECOVERY AND PUBLICATION ISOLATION
# 8 registry modes = 8
# ==============================================

def test_recovery_publication_preserves_registry_isolation(
    registry_fixture,
):

    manager, store, _, active, standby = registry_fixture

    manager.invalidate_component_trust(
        "active",
        expected_generation=0,
    )

    unavailable = manager.update_component_status(
        "active",
        ComponentStatus.UNAVAILABLE,
        expected_generation=1,
    )

    assert unavailable.component_generation == 2

    baseline = dict(manager.components)

    baselines = (
        baseline["active"],
        baseline["standby"],
    )

    before = capture_state(manager, store)

    # Private publication must reject an invocation
    # outside the required recovery execution scope.

    with pytest.raises(
        RuntimeError,
        match="recovery execution scope",
    ):

        manager._publish_recovery_snapshots(
            baselines,
            baselines,
        )

    assert_state_preserved(
        registry_fixture,
        before,
    )

    engine = ASLFREngine(manager)

    callback_objects = []

    def rejecting_health_check(candidate):

        callback_objects.append(candidate)

        mutate_detached_component(candidate)

        return False

    with pytest.raises(
        RuntimeError,
        match="(?i)replacement health check failed",
    ):

        engine.failover(
            "active",
            health_check=rejecting_health_check,
        )

    assert len(callback_objects) == 1
    assert dict(manager.components) == baseline

    if store is not None:

        assert store.get_components() == before[1]

        records = store.get_recovery_records()

        assert len(records) == 1
        assert records[0]["state"] == "ABORTED"

    def accepting_health_check(candidate):

        callback_objects.append(candidate)

        return True

    promoted = engine.failover(
        "active",
        health_check=accepting_health_check,
    )

    assert len(callback_objects) == 2

    former = manager.get_component_snapshot("active")
    replacement = manager.get_component_snapshot("standby")

    assert former.role is ComponentRole.STANDBY
    assert former.standby_for == "standby"
    assert former.status is ComponentStatus.UNAVAILABLE
    assert former.config_verified is False
    assert former.component_generation == 3

    assert replacement.role is ComponentRole.ACTIVE
    assert replacement.standby_for is None
    assert replacement.status is ComponentStatus.HEALTHY
    assert replacement.config_verified is True
    assert replacement.component_generation == 1

    assert promoted == replacement
    assert promoted is not replacement

    assert baseline["active"].component_generation == 2
    assert baseline["standby"].component_generation == 0

    assert active.role is ComponentRole.ACTIVE
    assert standby.role is ComponentRole.STANDBY

    assert active.component_generation == 0
    assert standby.component_generation == 0

    assert manager._recovery_in_progress is False

    manager.assert_recovery_unrestricted(
        "active",
        "standby",
    )

    if store is not None:

        records = store.get_recovery_records()

        assert sorted(
            record["state"] for record in records
        ) == ["ABORTED", "COMPLETED"]

    committed = capture_state(manager, store)

    # Neither returned recovery results, historical
    # registration objects nor retained callback objects
    # may mutate the newly committed registry.

    mutate_detached_component(promoted)
    mutate_detached_component(active)
    mutate_detached_component(standby)
    mutate_detached_component(callback_objects[-1])

    assert_state_preserved(
        registry_fixture,
        committed,
    )
