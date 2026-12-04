"""Permanent strategy and combined generation exhaustion tests.

These tests distinguish historical consistency from
generation-related operational eligibility.

They do not establish complete authorization, atomic
operation ownership, or physical enforcement.
"""

import sqlite3

from contextlib import closing
from dataclasses import replace
from datetime import datetime, timezone
from itertools import product
from unittest.mock import patch

import pytest

from backend.app.core.component_manager import (
    ComponentManager,
    ComponentRole,
    ComponentStatus,
    Formation,
    SecurityComponent,
)

from backend.app.core.event_store import EventStore

from backend.app.core.trust_generation import (
    build_trust_generation_context,
    require_operational_generation_capacity,
)

from backend.app.models.acrr_models import MAX_ACRR_GENERATION


MAX = (1 << 63) - 1

DIGEST_A = "a" * 64
DIGEST_B = "b" * 64

FORMATION_LAYERS = tuple(
    product(
        tuple(Formation),
        range(1, 9),
    )
)

PATTERNS = {
    "ordinary": frozenset(),
    "target-exhausted": frozenset({"target"}),
    "active-exhausted": frozenset({"active"}),
    "strategy-exhausted": frozenset({"strategy"}),
    "all-exhausted": frozenset({
        "target",
        "active",
        "strategy",
    }),
}


# ==============================================
# A. SHARED FIXTURES AND HELPERS
# ==============================================

@pytest.fixture(
    params=FORMATION_LAYERS,
    ids=[
        f"{formation.value}-L{layer}"
        for formation, layer in FORMATION_LAYERS
    ],
)
def generation_fixture(request, tmp_path):

    assert MAX_ACRR_GENERATION == MAX

    formation, layer = request.param

    database = tmp_path / "strategy-exhaustion.sqlite3"

    store = EventStore(database)

    manager = ComponentManager(event_store=store)

    function = f"layer_{layer}_defense"

    active = SecurityComponent(
        component_id="active",
        formation=formation,
        layer_id=layer,
        function=function,
        role=ComponentRole.ACTIVE,
        status=ComponentStatus.HEALTHY,
        config_verified=True,
    )

    target = SecurityComponent(
        component_id="target",
        formation=formation,
        layer_id=layer,
        function=function,
        role=ComponentRole.STANDBY,
        status=ComponentStatus.HEALTHY,
        standby_for="active",
        config_verified=True,
    )

    manager.register_many([active, target])

    return manager, store, database, formation.value, layer


def restore(database):

    store = EventStore(database)

    manager = ComponentManager(event_store=store)

    assert manager.load_persisted_components() == 2

    return manager, store


def durable_state(store):

    return (
        store.get_components(),
        store.get_strategy_revisions(),
        store.get_recovery_records(),
    )


def complete_state(manager, store):

    return (
        dict(manager.components),
        durable_state(store),
    )


def require_strategy(
    store,
    formation,
    layer,
    generation,
    strategy_id="strategy-a",
    digest=DIGEST_A,
):

    return store.require_operational_strategy_revision(
        formation,
        layer,
        expected_generation=generation,
        active_strategy_id=strategy_id,
        configuration_digest=digest,
    )


def build_context(manager, revision):

    return build_trust_generation_context(
        manager.get_component_snapshot("target"),
        manager.get_component_snapshot("active"),
        revision,
        policy_version="exhaustion-policy-v1",
    )


def require_context_strategy(store, context):

    return require_strategy(
        store,
        context.formation,
        context.layer_id,
        context.strategy_generation,
        context.active_strategy_id,
        context.strategy_configuration_digest,
    )


def establish_strategy(store, formation, layer):

    initial = store.initialize_strategy_revision(
        formation,
        layer,
    )

    assert initial["strategy_generation"] == 0
    assert initial["active_strategy_id"] is None

    revision = store.advance_strategy_revision(
        formation,
        layer,
        expected_generation=0,
        active_strategy_id="strategy-a",
        configuration_digest=DIGEST_A,
    )

    assert revision["strategy_generation"] == 1

    return revision


def seed_near_limit(
    database,
    formation,
    layer,
    exhausted,
):

    # Fixture-only SQL, using pytest's temporary database.
    # No application runtime database is accessed.

    with closing(sqlite3.connect(database)) as connection:

        with connection:

            for component_id in ("active", "target"):

                if component_id not in exhausted:
                    continue

                cursor = connection.execute(
                    """
                    UPDATE security_components
                    SET component_generation = ?,
                        status = 'degraded'
                    WHERE component_id = ?
                    """,
                    (MAX - 1, component_id),
                )

                assert cursor.rowcount == 1

            if "strategy" in exhausted:

                cursor = connection.execute(
                    """
                    INSERT INTO defensive_strategy_revisions (
                        formation,
                        layer_id,
                        strategy_generation,
                        active_strategy_id,
                        configuration_digest,
                        updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        formation,
                        layer,
                        MAX - 1,
                        "strategy-a",
                        DIGEST_A,
                        datetime.now(timezone.utc).isoformat(),
                    ),
                )

                assert cursor.rowcount == 1


def assert_component_eligibility(
    manager,
    component_id,
    exhausted,
):

    if exhausted:

        with pytest.raises(
            PermissionError,
            match="(?i)generation exhausted",
        ):

            manager.assert_recovery_unrestricted(
                component_id
            )

    else:

        manager.assert_recovery_unrestricted(
            component_id
        )


def assert_strategy_eligibility(
    store,
    context,
    exhausted,
):

    if exhausted:

        with pytest.raises(
            PermissionError,
            match="(?i)generation exhausted",
        ):

            require_context_strategy(store, context)

    else:

        revision = require_context_strategy(
            store,
            context,
        )

        assert (
            revision["strategy_generation"]
            == context.strategy_generation
        )

        assert (
            revision["active_strategy_id"]
            == context.active_strategy_id
        )

        assert (
            revision["configuration_digest"]
            == context.strategy_configuration_digest
        )


def assert_context_capacity(context, exhausted):

    if exhausted:

        with pytest.raises(
            PermissionError,
            match="(?i)generation exhausted",
        ):

            require_operational_generation_capacity(
                context
            )

    else:

        assert (
            require_operational_generation_capacity(
                context
            )
            is True
        )


def assert_standby_eligibility(manager, exhausted):

    if exhausted:

        with pytest.raises(
            (PermissionError, RuntimeError),
            match=(
                "(?i)generation exhausted"
                "|no eligible trusted standby"
            ),
        ):

            manager.get_authorized_standby("active")

    else:

        standby = manager.get_authorized_standby("active")

        assert standby.component_id == "target"

        assert standby.role is ComponentRole.STANDBY

        assert standby.config_verified is True


# ==============================================
# B. ORDINARY STRATEGY ELIGIBILITY
#
# 2 formations x 8 layers = 16 cases
# ==============================================

def test_operational_strategy_requires_current_binding(
    generation_fixture,
):

    manager, store, database, formation, layer = (
        generation_fixture
    )

    registry_before = dict(manager.components)

    # Missing revision.

    assert store.get_strategy_revision(
        formation, layer
    ) is None

    with pytest.raises(
        PermissionError,
        match="revision is missing",
    ):

        require_strategy(store, formation, layer, 1)

    assert store.get_strategy_revisions() == []

    # Unknown initialized binding.

    initial = store.initialize_strategy_revision(
        formation, layer
    )

    assert initial["strategy_generation"] == 0

    assert initial["active_strategy_id"] is None

    with pytest.raises(
        PermissionError,
        match="binding is unknown",
    ):

        require_strategy(store, formation, layer, 0)

    assert store.get_strategy_revision(
        formation, layer
    ) == initial

    # Established binding.

    established = store.advance_strategy_revision(
        formation,
        layer,
        expected_generation=0,
        active_strategy_id="strategy-a",
        configuration_digest=DIGEST_A,
    )

    assert established["strategy_generation"] == 1

    before = complete_state(manager, store)

    assert require_strategy(
        store, formation, layer, 1
    ) == established

    context = build_context(manager, established)

    assert_context_capacity(context, False)

    # Reject historical and future generations.

    for generation in (0, 2):

        with pytest.raises(
            PermissionError,
            match="generation mismatch",
        ):

            require_strategy(
                store, formation, layer, generation
            )

    # Reject mismatched strategy identities or digests.

    for strategy_id, digest in (
        ("strategy-b", DIGEST_A),
        ("strategy-a", DIGEST_B),
    ):

        with pytest.raises(
            PermissionError,
            match="binding mismatch",
        ):

            require_strategy(
                store,
                formation,
                layer,
                1,
                strategy_id,
                digest,
            )

    # Reject malformed expected generations.

    for invalid in (True, -1, MAX + 1):

        with pytest.raises(ValueError):

            require_strategy(
                store, formation, layer, invalid
            )

    # Fail closed on durable read failure.

    with patch.object(
        store,
        "get_strategy_revision",
        side_effect=OSError("Injected read failure"),
    ):

        with pytest.raises(
            PermissionError,
            match="could not be established",
        ):

            require_strategy(store, formation, layer, 1)

    # Reject an inconsistent durable identity.

    wrong_identity = dict(established)

    wrong_identity["layer_id"] = (
        2 if layer == 1 else 1
    )

    with patch.object(
        store,
        "get_strategy_revision",
        return_value=wrong_identity,
    ):

        with pytest.raises(
            PermissionError,
            match="could not be established",
        ):

            require_strategy(store, formation, layer, 1)

    # Returned revisions must remain detached.

    detached = require_strategy(
        store, formation, layer, 1
    )

    detached["strategy_generation"] = MAX

    assert store.get_strategy_revision(
        formation, layer
    ) == established

    assert complete_state(manager, store) == before

    assert dict(manager.components) == registry_before

    fresh_manager, fresh_store = restore(database)

    assert complete_state(
        fresh_manager, fresh_store
    ) == before

    assert require_strategy(
        fresh_store, formation, layer, 1
    ) == established


# ==============================================
# C. STRATEGY EXHAUSTION
#
# 2 formations x 8 layers = 16 cases
# ==============================================

def test_exhausted_strategy_is_not_operationally_eligible(
    generation_fixture,
):

    manager, store, database, formation, layer = (
        generation_fixture
    )

    seed_near_limit(
        database,
        formation,
        layer,
        {"strategy"},
    )

    near_limit = require_strategy(
        store, formation, layer, MAX - 1
    )

    historical = build_context(manager, near_limit)

    assert_context_capacity(historical, False)

    peer = EventStore(database)

    maximum = store.advance_strategy_revision(
        formation,
        layer,
        expected_generation=MAX - 1,
        active_strategy_id="strategy-a",
        configuration_digest=DIGEST_A,
        force_advance=True,
    )

    assert maximum["strategy_generation"] == MAX

    before = complete_state(manager, store)

    # Matching current and historical expectations
    # cannot authorize the exhausted durable binding.

    for reader, generation in (
        (store, MAX),
        (peer, MAX - 1),
    ):

        with pytest.raises(
            PermissionError,
            match="generation exhausted",
        ):

            require_strategy(
                reader, formation, layer, generation
            )

    # Historical inspection remains available.

    assert store.get_strategy_revision(
        formation, layer
    ) == maximum

    current = build_context(manager, maximum)

    assert current.strategy_generation == MAX

    assert_context_capacity(current, True)

    # Each generation field must independently prevent
    # operational capacity validation when exhausted.

    for field in (
        "component_generation",
        "active_component_generation",
        "strategy_generation",
    ):

        exhausted_context = replace(
            historical,
            **{field: MAX},
        )

        with pytest.raises(
            PermissionError,
            match=field,
        ):

            require_operational_generation_capacity(
                exhausted_context
            )

    # Capacity validation does not establish freshness.

    assert_context_capacity(historical, False)

    # Maximum-generation no-op remains permitted.

    unchanged = store.advance_strategy_revision(
        formation,
        layer,
        expected_generation=MAX,
        active_strategy_id="strategy-a",
        configuration_digest=DIGEST_A,
    )

    assert unchanged == maximum

    for strategy_id, digest, force in (
        ("strategy-a", DIGEST_A, True),
        (None, None, False),
        ("strategy-b", DIGEST_B, False),
    ):

        with pytest.raises(
            OverflowError,
            match="maximum value",
        ):

            store.advance_strategy_revision(
                formation,
                layer,
                expected_generation=MAX,
                active_strategy_id=strategy_id,
                configuration_digest=digest,
                force_advance=force,
            )

        assert complete_state(manager, store) == before

    # Durable exhaustion must survive reopening.

    fresh_manager, fresh_store = restore(database)

    assert complete_state(
        fresh_manager, fresh_store
    ) == before

    assert_strategy_eligibility(
        fresh_store,
        current,
        True,
    )

    # Components themselves remain unaffected.

    fresh_manager.assert_recovery_unrestricted(
        "active", "target"
    )

    assert_standby_eligibility(
        fresh_manager, False
    )


# ==============================================
# D. COMBINED GENERATION EXHAUSTION
#
# 16 formation-layer pairs x 5 patterns = 80
# ==============================================

@pytest.mark.parametrize(
    "pattern",
    tuple(PATTERNS),
)
def test_combined_generation_exhaustion_lifecycle(
    generation_fixture,
    pattern,
):

    manager, store, database, formation, layer = (
        generation_fixture
    )

    exhausted = PATTERNS[pattern]

    seed_near_limit(
        database,
        formation,
        layer,
        exhausted,
    )

    if "strategy" not in exhausted:

        establish_strategy(
            store, formation, layer
        )

    manager, store = restore(database)

    stale_manager, peer_store = restore(database)

    initial_revision = store.get_strategy_revision(
        formation, layer
    )

    historical = build_context(
        manager, initial_revision
    )

    # All generation prerequisites pass before MAX.

    manager.assert_recovery_unrestricted(
        "active", "target"
    )

    assert_strategy_eligibility(
        store, historical, False
    )

    assert_context_capacity(historical, False)

    # Advance selected components through supported APIs.

    for component_id in ("active", "target"):

        if component_id not in exhausted:
            continue

        previous = manager.get_component_snapshot(
            component_id
        )

        assert previous.component_generation == MAX - 1

        assert previous.status is ComponentStatus.DEGRADED

        advanced = manager.update_component_status(
            component_id,
            ComponentStatus.HEALTHY,
            expected_generation=MAX - 1,
        )

        assert advanced.component_generation == MAX

        assert advanced.config_verified is True

    # Advance the strategy when required.

    if "strategy" in exhausted:

        revision = store.advance_strategy_revision(
            formation,
            layer,
            expected_generation=MAX - 1,
            active_strategy_id="strategy-a",
            configuration_digest=DIGEST_A,
            force_advance=True,
        )

        assert revision["strategy_generation"] == MAX

    else:

        revision = store.get_strategy_revision(
            formation, layer
        )

        assert revision == initial_revision

    current = build_context(manager, revision)

    assert current.component_generation == (
        MAX if "target" in exhausted else 0
    )

    assert current.active_component_generation == (
        MAX if "active" in exhausted else 0
    )

    assert current.strategy_generation == (
        MAX if "strategy" in exhausted else 1
    )

    before = complete_state(manager, store)

    # Current authorization prerequisites.

    for component_id in ("active", "target"):

        assert_component_eligibility(
            manager,
            component_id,
            component_id in exhausted,
        )

    assert_strategy_eligibility(
        store,
        current,
        "strategy" in exhausted,
    )

    assert_context_capacity(
        current, bool(exhausted)
    )

    assert_standby_eligibility(
        manager,
        bool(exhausted & {"active", "target"}),
    )

    # Independent readers must observe durable
    # exhaustion even with historical expectations.

    for component_id in ("active", "target"):

        if component_id in exhausted:

            assert stale_manager.get_component_snapshot(
                component_id
            ).component_generation == MAX - 1

        assert_component_eligibility(
            stale_manager,
            component_id,
            component_id in exhausted,
        )

    assert_strategy_eligibility(
        peer_store,
        historical,
        "strategy" in exhausted,
    )

    # Historical contexts remain inspectable.
    # Capacity alone is not authoritative freshness.

    assert_context_capacity(historical, False)

    # Component no-op and overflow preservation.

    for component_id in ("active", "target"):

        if component_id not in exhausted:
            continue

        snapshot = manager.get_component_snapshot(
            component_id
        )

        assert manager.update_component_status(
            component_id,
            ComponentStatus.HEALTHY,
            expected_generation=MAX,
        ) == snapshot

        with pytest.raises(
            OverflowError,
            match="maximum value",
        ):

            manager.invalidate_component_trust(
                component_id,
                expected_generation=MAX,
            )

        with pytest.raises(
            OverflowError,
            match="maximum value",
        ):

            manager.update_component_status(
                component_id,
                ComponentStatus.COMPROMISED,
                expected_generation=MAX,
            )

    # Strategy no-op and overflow preservation.

    if "strategy" in exhausted:

        assert store.advance_strategy_revision(
            formation,
            layer,
            expected_generation=MAX,
            active_strategy_id="strategy-a",
            configuration_digest=DIGEST_A,
        ) == revision

        with pytest.raises(
            OverflowError,
            match="maximum value",
        ):

            store.advance_strategy_revision(
                formation,
                layer,
                expected_generation=MAX,
                active_strategy_id=None,
                configuration_digest=None,
            )

    assert complete_state(manager, store) == before

    assert store.get_recovery_records() == []

    # Reopen the database and reproduce all current
    # generation-related authorization results.

    fresh_manager, fresh_store = restore(database)

    assert complete_state(
        fresh_manager, fresh_store
    ) == before

    fresh_revision = fresh_store.get_strategy_revision(
        formation, layer
    )

    fresh_context = build_context(
        fresh_manager,
        fresh_revision,
    )

    assert fresh_context == current

    for component_id in ("active", "target"):

        assert_component_eligibility(
            fresh_manager,
            component_id,
            component_id in exhausted,
        )

    assert_strategy_eligibility(
        fresh_store,
        fresh_context,
        "strategy" in exhausted,
    )

    assert_context_capacity(
        fresh_context,
        bool(exhausted),
    )

    assert_standby_eligibility(
        fresh_manager,
        bool(exhausted & {"active", "target"}),
    )

    assert complete_state(
        fresh_manager, fresh_store
    ) == before
