"""Permanent regression for component generation exhaustion.

Maximum-generation components must remain readable but
must not satisfy generation-dependent operational eligibility.

Near-limit fixture initialization is performed exclusively
in isolated test registries and temporary SQLite databases.
"""

import sqlite3

from contextlib import closing
from dataclasses import replace
from itertools import product
from types import SimpleNamespace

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

from backend.app.core.firewall_policy_engine import (
    FirewallPolicyEngine,
    RotationStatus,
)

from backend.app.core.suricata_adapter import (
    SuricataTelemetryAdapter,
)


MAX = (1 << 63) - 1

MODES = tuple(
    product(
        tuple(Formation),
        (False, True),
    )
)


@pytest.fixture(
    params=MODES,
    ids=[
        f"{formation.value}-"
        f"{'durable' if durable else 'memory'}"
        for formation, durable in MODES
    ],
)
def exhaustion_fixture(request, tmp_path):

    formation, durable = request.param

    database = tmp_path / "component-exhaustion.sqlite3"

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

    manager.register_many([active, standby])

    return manager, store, database, formation


def restore(database):

    store = EventStore(database)

    manager = ComponentManager(event_store=store)

    assert manager.load_persisted_components() == 2

    return manager, store


def seed_generation(
    manager,
    store,
    database,
    component_id,
    generation,
    status,
):

    assert generation in (MAX - 1, MAX)

    if store is None:

        # White-box fixture initialization only.
        # Production mutation APIs are exercised below.

        with manager._lock:

            current = manager.get_component_snapshot(
                component_id
            )

            manager._components[component_id] = replace(
                current,
                component_generation=generation,
                status=status,
            )

        assert not database.exists()

        return manager, store

    # This database was created under pytest's tmp_path.

    with closing(sqlite3.connect(database)) as connection:

        with connection:

            cursor = connection.execute(
                """
                UPDATE security_components
                SET component_generation = ?,
                    status = ?
                WHERE component_id = ?
                """,
                (
                    generation,
                    status.value,
                    component_id,
                ),
            )

            assert cursor.rowcount == 1

    return restore(database)


def capture_state(manager, store):

    return (
        dict(manager.components),
        store.get_components() if store is not None else None,
        store.get_recovery_records() if store is not None else None,
        store.get_strategy_revisions() if store is not None else None,
    )


def assert_exhausted(manager, component_id):

    with pytest.raises(
        PermissionError,
        match="(?i)generation exhausted",
    ):

        manager.assert_recovery_unrestricted(
            component_id
        )


def assert_selection_denied(manager, active_id="active"):

    with pytest.raises(
        (PermissionError, RuntimeError),
        match=(
            "(?i)generation exhausted"
            "|no eligible trusted standby"
        ),
    ):

        manager.get_authorized_standby(active_id)


def assert_restoration(
    manager,
    store,
    database,
    exhausted_ids,
):

    if store is None:

        assert not database.exists()
        return

    fresh_manager, fresh_store = restore(database)

    assert capture_state(
        fresh_manager,
        fresh_store,
    ) == capture_state(manager, store)

    for component_id in manager.components:

        if component_id in exhausted_ids:

            assert_exhausted(
                fresh_manager,
                component_id,
            )

        else:

            fresh_manager.assert_recovery_unrestricted(
                component_id
            )


# ==============================================
# A. COMPONENT EXHAUSTION RESTRICTIONS
#
# 4 fixture modes x 2 roles x 2 operations = 16
# ==============================================

@pytest.mark.parametrize(
    "component_id",
    ("active", "standby"),
)
@pytest.mark.parametrize(
    "operation",
    ("invalidate", "compromise"),
)
def test_exhausted_component_is_operationally_restricted(
    exhaustion_fixture,
    component_id,
    operation,
):

    manager, store, database, formation = exhaustion_fixture

    manager, store = seed_generation(
        manager,
        store,
        database,
        component_id,
        MAX - 1,
        ComponentStatus.DEGRADED,
    )

    # Near-limit generations remain eligible for the
    # specific generation-related restriction check.

    manager.assert_recovery_unrestricted(component_id)

    stale_manager = (
        restore(database)[0]
        if store is not None
        else None
    )

    historical = manager.get_component_snapshot(
        component_id
    )

    assert historical.component_generation == MAX - 1
    assert historical.config_verified is True

    # Reach MAX through the supported mutation API.

    maximum = manager.update_component_status(
        component_id,
        ComponentStatus.HEALTHY,
        expected_generation=MAX - 1,
    )

    assert maximum.component_generation == MAX
    assert maximum.config_verified is True
    assert maximum.status is ComponentStatus.HEALTHY

    assert historical.component_generation == MAX - 1
    assert historical.status is ComponentStatus.DEGRADED

    before = capture_state(manager, store)

    # Restriction applies immediately at MAX, even
    # before an invalidation attempt fails.

    assert_exhausted(manager, component_id)

    assert_selection_denied(manager)

    # Historical retrieval remains valid.

    assert manager.get_component(
        component_id
    ) == maximum

    # No-op operations do not require advancement.

    unchanged = manager.update_component_status(
        component_id,
        ComponentStatus.HEALTHY,
        expected_generation=MAX,
    )

    assert unchanged == maximum

    # Security-critical advancement cannot wrap,
    # reset or change committed trust at MAX.

    with pytest.raises(
        OverflowError,
        match="(?i)maximum value",
    ):

        if operation == "invalidate":

            manager.invalidate_component_trust(
                component_id,
                expected_generation=MAX,
            )

        else:

            manager.update_component_status(
                component_id,
                ComponentStatus.COMPROMISED,
                expected_generation=MAX,
            )

    assert capture_state(manager, store) == before

    assert_exhausted(manager, component_id)

    assert_selection_denied(manager)

    # The other component must not be unnecessarily
    # restricted by this generation check.

    counterpart_id = (
        "standby"
        if component_id == "active"
        else "active"
    )

    manager.assert_recovery_unrestricted(
        counterpart_id
    )

    # Independent managers must consult durable
    # exhaustion even if their local generation is stale.

    if stale_manager is not None:

        assert stale_manager.get_component(
            component_id
        ).component_generation == MAX - 1

        assert_exhausted(
            stale_manager,
            component_id,
        )

        assert_selection_denied(stale_manager)

        stale_manager.assert_recovery_unrestricted(
            counterpart_id
        )

    # Actual Layer 1 component authorization methods.
    # No real firewall or sensor is started.

    if component_id == "active":

        firewall = SimpleNamespace(
            component_manager=manager,
            LAYER_ID=1,
            LAYER_FUNCTION="external_perimeter_defense",
            _validate_identifier=lambda value, name: None,
        )

        strategy = SimpleNamespace(
            layer_id=1,
            status=RotationStatus.ACTIVE,
            verified=True,
            formation=formation.value,
        )

        with pytest.raises(
            PermissionError,
            match="(?i)generation exhausted",
        ):

            FirewallPolicyEngine._authorize_component(
                firewall,
                strategy,
                "active",
            )

        adapter = SimpleNamespace(
            component_manager=manager,
            component_id="active",
            source_formation=formation.value,
        )

        with pytest.raises(
            ValueError,
            match="(?i)generation exhausted",
        ):

            SuricataTelemetryAdapter._validate_component(
                adapter
            )

    assert capture_state(manager, store) == before

    assert_restoration(
        manager,
        store,
        database,
        {component_id},
    )

    if store is not None:

        fresh_manager, _ = restore(database)

        assert_selection_denied(fresh_manager)


# ==============================================
# B. EXHAUSTED ASLFR PARTICIPANTS
#
# 4 fixture modes x 2 participants = 8
# ==============================================

@pytest.mark.parametrize(
    "exhausted_id",
    ("active", "standby"),
)
def test_aslfr_rejects_exhausted_participant_before_callback(
    exhaustion_fixture,
    exhausted_id,
):

    manager, store, database, _ = exhaustion_fixture

    manager.update_component_status(
        "active",
        ComponentStatus.UNAVAILABLE,
        expected_generation=0,
    )

    manager, store = seed_generation(
        manager,
        store,
        database,
        exhausted_id,
        MAX,
        (
            ComponentStatus.UNAVAILABLE
            if exhausted_id == "active"
            else ComponentStatus.HEALTHY
        ),
    )

    before = capture_state(manager, store)

    calls = []

    def health_check(candidate):

        calls.append(candidate)
        return True

    engine = ASLFREngine(manager)

    with pytest.raises(
        (PermissionError, RuntimeError, OverflowError),
        match=(
            "(?i)generation exhausted"
            "|no eligible trusted standby"
        ),
    ):

        engine.failover(
            "active",
            health_check=health_check,
        )

    assert calls == []

    assert capture_state(manager, store) == before

    assert manager._recovery_in_progress is False

    assert_exhausted(manager, exhausted_id)

    if store is not None:

        assert store.get_recovery_records() == []

    assert_restoration(
        manager,
        store,
        database,
        {exhausted_id},
    )


# ==============================================
# C. PREVENT PROMOTION INTO EXHAUSTION
#
# 4 fixture modes = 4
# ==============================================

def test_aslfr_prevents_promotion_into_exhausted_generation(
    exhaustion_fixture,
):

    manager, store, database, _ = exhaustion_fixture

    manager.update_component_status(
        "active",
        ComponentStatus.UNAVAILABLE,
        expected_generation=0,
    )

    manager, store = seed_generation(
        manager,
        store,
        database,
        "standby",
        MAX - 1,
        ComponentStatus.HEALTHY,
    )

    manager.assert_recovery_unrestricted(
        "active",
        "standby",
    )

    assert manager.get_authorized_standby(
        "active"
    ).component_generation == MAX - 1

    before = capture_state(manager, store)

    calls = []

    def health_check(candidate):

        calls.append(candidate)
        return True

    with pytest.raises(
        OverflowError,
        match="(?i)promotion would exhaust",
    ):

        ASLFREngine(manager).failover(
            "active",
            health_check=health_check,
        )

    assert calls == []

    assert manager._recovery_in_progress is False

    assert capture_state(manager, store) == before

    if store is not None:

        assert store.get_recovery_records() == []

    # Rejection must not prematurely mark the
    # MAX-1 standby as already exhausted.

    manager.assert_recovery_unrestricted(
        "active",
        "standby",
    )

    assert_restoration(
        manager,
        store,
        database,
        set(),
    )


# ==============================================
# D. SAFE NEAR-LIMIT FORMER-ACTIVE RECOVERY
#
# 4 fixture modes = 4
# ==============================================

def test_aslfr_allows_safe_replacement_when_former_active_exhausts(
    exhaustion_fixture,
):

    manager, store, database, _ = exhaustion_fixture

    manager, store = seed_generation(
        manager,
        store,
        database,
        "active",
        MAX - 1,
        ComponentStatus.UNAVAILABLE,
    )

    historical = dict(manager.components)

    calls = []

    def health_check(candidate):

        calls.append(candidate)
        return True

    promoted = ASLFREngine(manager).failover(
        "active",
        health_check=health_check,
    )

    assert len(calls) == 1

    assert promoted.component_id == "standby"

    assert promoted.role is ComponentRole.ACTIVE

    assert promoted.status is ComponentStatus.HEALTHY

    assert promoted.config_verified is True

    assert promoted.standby_for is None

    assert promoted.component_generation == 1

    former = manager.get_component_snapshot("active")

    assert former.role is ComponentRole.STANDBY

    assert former.standby_for == "standby"

    assert former.status is ComponentStatus.UNAVAILABLE

    assert former.component_generation == MAX

    assert historical["active"].component_generation == MAX - 1

    assert historical["active"].role is ComponentRole.ACTIVE

    assert historical["standby"].component_generation == 0

    assert manager.get_component_snapshot(
        "standby"
    ) == promoted

    assert_exhausted(manager, "active")

    manager.assert_recovery_unrestricted("standby")

    assert_selection_denied(manager, "standby")

    assert manager._recovery_in_progress is False

    if store is not None:

        records = store.get_recovery_records()

        assert len(records) == 1

        assert records[0]["state"] == "COMPLETED"

    assert_restoration(
        manager,
        store,
        database,
        {"active"},
    )

    if store is not None:

        fresh_manager, _ = restore(database)

        assert_selection_denied(
            fresh_manager,
            "standby",
        )
