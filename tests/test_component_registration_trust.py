"""Permanent regression for initial component trust normalization.

Registration must normalize unsafe configuration trust
consistently in memory and durable storage without changing
caller-owned component objects or initial generations.
"""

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


UNSAFE_STATUSES = frozenset({
    ComponentStatus.SUSPECTED_COMPROMISE,
    ComponentStatus.COMPROMISED,
    ComponentStatus.FENCED,
})


def assert_persisted_component_matches(store, component):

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

    actual = {
        field: rows[0][field]
        for field in expected
    }

    assert actual == expected

    assert type(rows[0]["config_verified"]) is bool

    assert type(rows[0]["component_generation"]) is int


# ==============================================
# REGISTRATION TRUST NORMALIZATION MATRIX
#
# 2 formations
# x 2 roles
# x 2 storage modes
# x 2 registration interfaces
# x 6 statuses
# x 2 requested trust values
# = 192 permanent test cases
# ==============================================

@pytest.mark.parametrize(
    "formation",
    tuple(Formation),
    ids=lambda value: value.value,
)
@pytest.mark.parametrize(
    "role",
    tuple(ComponentRole),
    ids=lambda value: value.value,
)
@pytest.mark.parametrize(
    "durable",
    (False, True),
    ids=("memory", "durable"),
)
@pytest.mark.parametrize(
    "batch",
    (False, True),
    ids=("single", "batch"),
)
@pytest.mark.parametrize(
    "initial_status",
    tuple(ComponentStatus),
    ids=lambda value: value.value,
)
@pytest.mark.parametrize(
    "requested_trust",
    (False, True),
    ids=("untrusted", "trusted"),
)
def test_registration_normalizes_unsafe_configuration_trust(
    tmp_path,
    formation,
    role,
    durable,
    batch,
    initial_status,
    requested_trust,
):

    database = tmp_path / "registration-trust.sqlite3"

    store = EventStore(database) if durable else None

    manager = ComponentManager(event_store=store)

    active = SecurityComponent(
        component_id="active",
        formation=formation,
        layer_id=1,
        function="external_perimeter_defense",
        role=ComponentRole.ACTIVE,
        status=ComponentStatus.HEALTHY,
        config_verified=True,
        component_generation=0,
    )

    standby = SecurityComponent(
        component_id="standby",
        formation=formation,
        layer_id=1,
        function="external_perimeter_defense",
        role=ComponentRole.STANDBY,
        status=ComponentStatus.HEALTHY,
        standby_for="active",
        config_verified=True,
        component_generation=0,
    )

    subject = (
        active
        if role is ComponentRole.ACTIVE
        else standby
    )

    counterpart = (
        standby
        if role is ComponentRole.ACTIVE
        else active
    )

    subject.status = initial_status

    subject.config_verified = requested_trust

    active_before = replace(active)

    standby_before = replace(standby)

    subject_before = replace(subject)

    counterpart_before = replace(counterpart)

    expected_trust = (
        requested_trust
        and initial_status not in UNSAFE_STATUSES
    )

    expected_subject = replace(
        subject,
        config_verified=expected_trust,
    )

    # Initial registration must normalize only the
    # independent, manager-owned registration candidate.

    if batch:

        manager.register_many([active, standby])

    else:

        manager.register(active)

        manager.register(standby)

    # ==========================================
    # A. CALLER-OWNED OBJECT PRESERVATION
    # ==========================================

    assert active == active_before

    assert standby == standby_before

    assert subject == subject_before

    assert subject.config_verified is requested_trust

    assert counterpart == counterpart_before

    # ==========================================
    # B. AUTHORITATIVE REGISTERED STATE
    # ==========================================

    assert set(manager.components) == {
        "active",
        "standby",
    }

    registered = manager.get_component_snapshot(
        subject.component_id
    )

    registered_counterpart = manager.get_component_snapshot(
        counterpart.component_id
    )

    assert registered == expected_subject

    assert registered is not subject

    assert registered.config_verified is expected_trust

    assert registered.status is initial_status

    assert registered.component_generation == 0

    assert registered.role is role

    assert registered.formation is formation

    assert registered.layer_id == 1

    assert registered.function == "external_perimeter_defense"

    assert registered_counterpart == counterpart_before

    assert registered_counterpart is not counterpart

    assert registered_counterpart.component_generation == 0

    assert registered_counterpart.config_verified is True

    # ==========================================
    # C. TOPOLOGY PRESERVATION
    # ==========================================

    registered_active = manager.get_component("active")

    registered_standby = manager.get_component("standby")

    assert registered_active.role is ComponentRole.ACTIVE

    assert registered_active.standby_for is None

    assert registered_standby.role is ComponentRole.STANDBY

    assert registered_standby.standby_for == "active"

    # ==========================================
    # D. UNSAFE TRUST NORMALIZATION
    # ==========================================

    if initial_status in UNSAFE_STATUSES:

        assert registered.config_verified is False

    else:

        assert registered.config_verified is requested_trust

    # ==========================================
    # E. DURABLE CONSISTENCY AND RESTORATION
    # ==========================================

    if durable:

        assert len(store.get_components()) == 2

        assert_persisted_component_matches(
            store,
            registered,
        )

        assert_persisted_component_matches(
            store,
            registered_counterpart,
        )

        persisted_before = store.get_components()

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

        assert reopened.get_components() == persisted_before

        assert reopened.get_recovery_records() == []

        assert reopened.get_strategy_revisions() == []

        restored_subject = restored.get_component_snapshot(
            subject.component_id
        )

        assert restored_subject == expected_subject

        assert restored_subject.config_verified is expected_trust

        assert restored_subject.component_generation == 0

    else:

        assert not database.exists()

    # ==========================================
    # F. FINAL CALLER PRESERVATION
    # ==========================================

    assert active == active_before

    assert standby == standby_before
