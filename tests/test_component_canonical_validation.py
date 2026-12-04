"""Permanent regression for canonical component validation.

ComponentManager and EventStore must reject noncanonical
component inputs consistently and preserve authoritative
state when registration or mutation is rejected.
"""

from dataclasses import fields, replace
from itertools import product

import pytest

from backend.app.core.component_manager import (
    ComponentManager,
    ComponentRole,
    ComponentStatus,
    Formation,
    SecurityComponent,
)

from backend.app.core.event_store import EventStore


MAX_GENERATION = (1 << 63) - 1


class IntegerSubclass(int):
    pass


class StringSubclass(str):
    pass


# ==============================================
# A. CANONICAL INPUT INVENTORY
# ==============================================

CASES = (
    (
        "component-id-subclass",
        "component_id",
        StringSubclass("candidate"),
        False,
    ),
    (
        "component-id-whitespace",
        "component_id",
        " candidate ",
        False,
    ),
    (
        "component-id-nul",
        "component_id",
        "candidate" + chr(0) + "suffix",
        False,
    ),
    (
        "component-id-invalid-unicode",
        "component_id",
        "candidate" + chr(0xD800),
        False,
    ),
    (
        "function-subclass",
        "function",
        StringSubclass("external_perimeter_defense"),
        False,
    ),
    (
        "function-whitespace",
        "function",
        " external_perimeter_defense ",
        False,
    ),
    (
        "function-nul",
        "function",
        "external" + chr(0) + "defense",
        False,
    ),
    (
        "function-invalid-unicode",
        "function",
        chr(0xD800),
        False,
    ),
    (
        "generation-subclass",
        "component_generation",
        IntegerSubclass(0),
        False,
    ),
    (
        "generation-boolean",
        "component_generation",
        False,
        False,
    ),
    (
        "generation-negative",
        "component_generation",
        -1,
        False,
    ),
    (
        "generation-overflow",
        "component_generation",
        MAX_GENERATION + 1,
        False,
    ),
    (
        "layer-subclass",
        "layer_id",
        IntegerSubclass(1),
        False,
    ),
    (
        "layer-boolean",
        "layer_id",
        True,
        False,
    ),
    (
        "canonical-control",
        "component_id",
        "candidate",
        True,
    ),
    (
        "literal-backslash-control",
        "component_id",
        r"candidate\x00literal",
        True,
    ),
)

STANDBY_CASES = (
    (
        "standby-pointer-subclass",
        "standby_for",
        StringSubclass("owner"),
        False,
    ),
    (
        "standby-pointer-whitespace",
        "standby_for",
        " owner ",
        False,
    ),
    (
        "standby-pointer-nul",
        "standby_for",
        "owner" + chr(0),
        False,
    ),
    (
        "standby-pointer-invalid-unicode",
        "standby_for",
        "owner" + chr(0xD800),
        False,
    ),
)

INTERFACES = (
    "manager-memory-single",
    "manager-memory-batch",
    "manager-durable-single",
    "manager-durable-batch",
    "store-direct-single",
    "store-direct-batch",
)


def registration_parameters():

    parameters = []

    for formation, role, interface in product(
        tuple(Formation),
        tuple(ComponentRole),
        INTERFACES,
    ):

        cases = CASES

        if role is ComponentRole.STANDBY:

            cases += STANDBY_CASES

        for case_name, field, value, valid in cases:

            parameters.append(
                pytest.param(
                    formation,
                    role,
                    interface,
                    field,
                    value,
                    valid,
                    id=(
                        f"{formation.value}__"
                        f"{role.value}__"
                        f"{interface}__"
                        f"{case_name}"
                    ),
                )
            )

    assert len(parameters) == 432

    return parameters


# ==============================================
# B. REGRESSION SUPPORT UTILITIES
# ==============================================

def make_component(
    formation,
    role,
    component_id="candidate",
):

    return SecurityComponent(
        component_id=component_id,
        formation=formation,
        layer_id=1,
        function="external_perimeter_defense",
        role=role,
        status=ComponentStatus.HEALTHY,
        standby_for=(
            "owner"
            if role is ComponentRole.STANDBY
            else None
        ),
        config_verified=True,
        component_generation=0,
    )


def database_state(store):

    if store is None:
        return None

    return (
        store.get_components(),
        store.get_recovery_records(),
        store.get_strategy_revisions(),
    )


def exact_component_state(component):

    # Equality alone cannot distinguish an integer or
    # string subclass from its corresponding base type.

    return tuple(
        (
            field.name,
            type(getattr(component, field.name)),
            getattr(component, field.name),
        )
        for field in fields(component)
    )


def assert_persisted_matches(store, component):

    rows = store.get_components(component.component_id)

    assert len(rows) == 1

    expected = {
        "component_id": component.component_id,
        "formation": component.formation.value,
        "layer_id": component.layer_id,
        "function": component.function,
        "role": component.role.value,
        "status": component.status.value,
        "standby_for": component.standby_for,
        "config_verified": component.config_verified,
        "component_generation": component.component_generation,
    }

    assert {
        field: rows[0][field]
        for field in expected
    } == expected

    assert type(rows[0]["component_generation"]) is int
    assert type(rows[0]["layer_id"]) is int
    assert type(rows[0]["config_verified"]) is bool


# ==============================================
# C. REGISTRATION AND PERSISTENCE MATRIX
# ==============================================

@pytest.mark.parametrize(
    "formation,role,interface,field,value,valid",
    registration_parameters(),
)
def test_canonical_registration_contract(
    tmp_path,
    formation,
    role,
    interface,
    field,
    value,
    valid,
):

    database = tmp_path / "canonical.sqlite3"

    durable = "memory" not in interface

    direct_store = interface.startswith("store-")

    batch = interface.endswith("-batch")

    store = EventStore(database) if durable else None

    manager = ComponentManager(event_store=store)

    owner = make_component(
        formation,
        ComponentRole.ACTIVE,
        "owner",
    )

    manager.register(owner)

    candidate = replace(
        make_component(formation, role),
        **{field: value},
    )

    guard = make_component(
        formation,
        ComponentRole.ACTIVE,
        "batch-control",
    )

    registry_before = dict(manager.components)

    database_before = database_state(store)

    candidate_before = exact_component_state(candidate)

    guard_before = exact_component_state(guard)

    owner_before = exact_component_state(owner)

    def register_candidate():

        if interface == "store-direct-single":

            assert store.store_component(
                candidate,
                allow_update=False,
            ) is True

        elif interface == "store-direct-batch":

            assert store.store_components(
                [guard, candidate],
                allow_update=False,
            ) is True

        elif batch:

            manager.register_many(
                [guard, candidate]
            )

        else:

            manager.register(candidate)

    if not valid:

        # Invalid UTF-8 must be rejected explicitly,
        # not merely by SQLite's encoding machinery.

        with pytest.raises(ValueError) as captured:

            register_candidate()

        assert not isinstance(
            captured.value,
            UnicodeEncodeError,
        )

        # Rejected batch registration must not leave
        # the preceding valid control component behind.

        assert dict(manager.components) == registry_before

        assert database_state(store) == database_before

        assert "batch-control" not in manager.components

        assert candidate.component_id not in manager.components

    else:

        register_candidate()

        if direct_store:

            # Direct persistence does not publish new
            # objects into a separate manager registry.

            assert dict(manager.components) == registry_before

        else:

            expected_ids = {"owner", candidate.component_id}

            if batch:

                expected_ids.add("batch-control")

            assert set(manager.components) == expected_ids

            registered = manager.get_component_snapshot(
                candidate.component_id
            )

            assert registered == candidate

            assert registered is not candidate

            assert registered.component_generation == 0

            assert exact_component_state(
                registered
            ) == candidate_before

            if batch:

                assert manager.get_component_snapshot(
                    "batch-control"
                ) == guard

        if durable:

            expected_count = 3 if batch else 2

            assert len(store.get_components()) == expected_count

            assert_persisted_matches(store, candidate)

            if batch:

                assert_persisted_matches(store, guard)

    # Caller objects must remain unchanged for both
    # successful and rejected registration operations.

    assert exact_component_state(
        candidate
    ) == candidate_before

    assert exact_component_state(guard) == guard_before

    assert exact_component_state(owner) == owner_before

    # Unrelated registry and database records must
    # remain unchanged in every scenario.

    assert manager.get_component_snapshot(
        "owner"
    ) == registry_before["owner"]

    if durable:

        owner_record_before = next(
            row for row in database_before[0]
            if row["component_id"] == "owner"
        )

        assert store.get_components(
            "owner"
        ) == [owner_record_before]

        assert store.get_recovery_records() == []

        assert store.get_strategy_revisions() == []

        committed = database_state(store)

        reopened = EventStore(database)

        assert database_state(reopened) == committed

        if not valid:

            assert committed == database_before

        elif not direct_store:

            restored = ComponentManager(
                event_store=reopened
            )

            assert restored.load_persisted_components() == (
                len(manager.components)
            )

            assert dict(restored.components) == dict(
                manager.components
            )

    else:

        assert not database.exists()


# ==============================================
# D. EXPECTED MUTATION GENERATION VALIDATION
#
# 2 formations x 2 storage modes x 2 APIs = 8
# ==============================================

@pytest.mark.parametrize(
    "formation",
    tuple(Formation),
    ids=lambda value: value.value,
)
@pytest.mark.parametrize(
    "durable",
    (False, True),
    ids=("memory", "durable"),
)
@pytest.mark.parametrize(
    "operation",
    ("status-update", "trust-invalidation"),
)
def test_mutation_rejects_noncanonical_expected_generation(
    tmp_path,
    formation,
    durable,
    operation,
):

    database = tmp_path / "expected-generation.sqlite3"

    store = EventStore(database) if durable else None

    manager = ComponentManager(event_store=store)

    active = make_component(
        formation,
        ComponentRole.ACTIVE,
        "owner",
    )

    standby = make_component(
        formation,
        ComponentRole.STANDBY,
        "standby",
    )

    manager.register_many([active, standby])

    registry_before = dict(manager.components)

    persisted_before = database_state(store)

    def mutate(expected_generation):

        if operation == "status-update":

            return manager.update_component_status(
                "owner",
                ComponentStatus.DEGRADED,
                expected_generation=expected_generation,
            )

        return manager.invalidate_component_trust(
            "owner",
            expected_generation=expected_generation,
        )

    # This value compares equal to G0, but its type
    # violates the exact integer generation contract.

    with pytest.raises(
        ValueError,
        match="expected_generation",
    ):

        mutate(IntegerSubclass(0))

    assert dict(manager.components) == registry_before

    assert database_state(store) == persisted_before

    # A valid base integer must still authorize the
    # intended mutation under the ordinary API rules.

    result = mutate(0)

    assert result.component_generation == 1

    assert type(result.component_generation) is int

    if operation == "status-update":

        assert result.status is ComponentStatus.DEGRADED

        assert result.config_verified is True

    else:

        assert result.status is ComponentStatus.HEALTHY

        assert result.config_verified is False

    assert manager.get_component_snapshot(
        "owner"
    ) == result

    assert manager.get_component_snapshot(
        "standby"
    ) == registry_before["standby"]

    assert active.component_generation == 0

    assert active.config_verified is True

    assert active.status is ComponentStatus.HEALTHY

    if durable:

        assert_persisted_matches(store, result)

        assert_persisted_matches(store, standby)

        assert store.get_recovery_records() == []

        assert store.get_strategy_revisions() == []

        reopened = EventStore(database)

        restored = ComponentManager(
            event_store=reopened
        )

        assert restored.load_persisted_components() == 2

        assert dict(restored.components) == dict(
            manager.components
        )

    else:

        assert not database.exists()
