"""Permanent identity inventory and lifecycle regression."""

from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone

import pytest

from backend.app.models.layer3_identity_models import (
    IdentityCategory,
    IdentityLifecycle as L,
    IdentityReference,
)

from backend.app.core.layer3_identity_inventory import (
    ALLOWED_TRANSITIONS,
    MAX_INVENTORY_ENTRIES,
    MAX_REVISION,
    DuplicateIdentityError,
    IdentityInventory,
    IdentityKey,
    IdentityNotFoundError,
    InventoryCapacityError,
    InventoryEntry,
    InventoryError,
    InventoryEvent,
    InventoryEventKind,
    InventoryUpdate,
    InvalidTransitionError,
    RevisionConflictError,
    identity_key,
)


NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)

EXPECTED = {
    L.ENROLLED: {L.VERIFIED, L.REVOKED, L.RETIRED},
    L.VERIFIED: {
        L.ACTIVE, L.SUSPENDED, L.REVOKED,
        L.EXPIRED, L.RETIRED,
    },
    L.ACTIVE: {
        L.SUSPENDED, L.REVOKED,
        L.EXPIRED, L.RETIRED,
    },
    L.SUSPENDED: {
        L.ACTIVE, L.REVOKED,
        L.EXPIRED, L.RETIRED,
    },
    L.REVOKED: {L.RETIRED},
    L.EXPIRED: {L.RETIRED},
    L.RETIRED: set(),
}


def identity(
    name="identity-1",
    issuer="issuer-1",
    category=IdentityCategory.HUMAN,
    lifecycle=L.ENROLLED,
):
    return IdentityReference(
        name, category, lifecycle, issuer
    )


def kwargs(inventory, seconds=0):
    return {
        "expected_revision": inventory.revision,
        "occurred_at": NOW + timedelta(seconds=seconds),
        "actor_reference": "actor-1",
        "reason_reference": "reason-1",
    }


def registered():
    empty = IdentityInventory()
    return empty.register(
        identity(), **kwargs(empty)
    ).inventory


def transition(inventory, target):
    return inventory.transition(
        identity_key(identity()),
        target,
        **kwargs(inventory),
    )


def at_state(state):
    inventory = registered()

    paths = {
        L.ENROLLED: [],
        L.VERIFIED: [L.VERIFIED],
        L.ACTIVE: [L.VERIFIED, L.ACTIVE],
        L.SUSPENDED: [L.VERIFIED, L.ACTIVE, L.SUSPENDED],
        L.REVOKED: [L.REVOKED],
        L.EXPIRED: [L.VERIFIED, L.EXPIRED],
        L.RETIRED: [L.RETIRED],
    }

    for target in paths[state]:
        inventory = transition(inventory, target).inventory

    return inventory


def test_exact_transition_matrix():
    assert dict(ALLOWED_TRANSITIONS) == EXPECTED


@pytest.mark.parametrize("current", list(L))
@pytest.mark.parametrize("target", list(L))
def test_complete_lifecycle_matrix(current, target):
    inventory = at_state(current)
    key = identity_key(identity())

    if target not in EXPECTED[current]:
        with pytest.raises(InvalidTransitionError):
            transition(inventory, target)

        assert inventory.get(key).identity.lifecycle is current

    else:
        updated = transition(inventory, target)

        assert updated.inventory.get(
            key
        ).identity.lifecycle is target

        assert updated.inventory.revision == inventory.revision + 1
        assert updated.event.previous_lifecycle is current
        assert updated.event.resulting_lifecycle is target
        assert updated.event.key == key
        assert updated.event.revision == updated.inventory.revision
        assert updated.inventory.get(key).registered_at == NOW
        assert inventory.get(key).identity.lifecycle is current
        assert updated.operational_execution_authorized is False


@pytest.mark.parametrize("category", list(IdentityCategory))
def test_register_all_identity_categories(category):
    empty = IdentityInventory()

    update = empty.register(
        identity(category=category),
        **kwargs(empty),
    )

    assert len(update.inventory.entries) == 1
    assert update.inventory.entries[0].identity.category is category
    assert update.inventory.revision == 1
    assert update.event.kind is InventoryEventKind.REGISTERED
    assert update.event.previous_lifecycle is None
    assert update.event.resulting_lifecycle is L.ENROLLED
    assert empty.entries == ()


@pytest.mark.parametrize(
    "state", [state for state in L if state is not L.ENROLLED]
)
def test_registration_cannot_bypass_lifecycle(state):
    empty = IdentityInventory()

    with pytest.raises(InventoryError):
        empty.register(
            identity(lifecycle=state),
            **kwargs(empty),
        )


def test_same_issuer_duplicate_rejected():
    inventory = registered()

    with pytest.raises(DuplicateIdentityError):
        inventory.register(
            identity(),
            **kwargs(inventory),
        )


@pytest.mark.parametrize("category", list(IdentityCategory))
def test_conflicting_registration_rejected(category):
    inventory = registered()

    with pytest.raises(DuplicateIdentityError):
        inventory.register(
            identity(category=category),
            **kwargs(inventory),
        )


def test_issuer_scoped_uniqueness():
    inventory = registered()

    updated = inventory.register(
        identity(issuer="issuer-2"),
        **kwargs(inventory),
    ).inventory

    assert len(updated.entries) == 2
    assert updated.contains(IdentityKey("issuer-1", "identity-1"))
    assert updated.contains(IdentityKey("issuer-2", "identity-1"))


def test_canonical_ordering():
    inventory = IdentityInventory()

    for name in ("z", "c", "a", "b"):
        inventory = inventory.register(
            identity(name=name),
            **kwargs(inventory),
        ).inventory

    assert [
        entry.identity.identity_id
        for entry in inventory.entries
    ] == ["a", "b", "c", "z"]


def test_unknown_identity_is_not_registered():
    inventory = registered()
    unknown = IdentityKey("issuer-2", "unknown")

    assert inventory.contains(unknown) is False

    with pytest.raises(IdentityNotFoundError):
        inventory.get(unknown)

    with pytest.raises(IdentityNotFoundError):
        inventory.transition(
            unknown, L.ACTIVE, **kwargs(inventory)
        )


def test_capacity_boundary():
    empty = IdentityInventory(capacity=1)

    inventory = empty.register(
        identity(), **kwargs(empty)
    ).inventory

    with pytest.raises(InventoryCapacityError):
        inventory.register(
            identity(name="identity-2"),
            **kwargs(inventory),
        )

    assert len(inventory.entries) == 1


@pytest.mark.parametrize(
    "bad",
    [
        0, -1, True, False, None, "1",
        1.0, MAX_INVENTORY_ENTRIES + 1,
    ],
)
def test_invalid_capacity(bad):
    with pytest.raises(ValueError):
        IdentityInventory(capacity=bad)


@pytest.mark.parametrize(
    "bad", [-1, True, False, None, "1", 1.5, MAX_REVISION + 1]
)
def test_invalid_snapshot_revision(bad):
    with pytest.raises(ValueError):
        IdentityInventory(revision=bad)


@pytest.mark.parametrize("expected_revision", [0, 2, 100])
def test_stale_registration_revision_rejected(expected_revision):
    inventory = registered()
    arguments = kwargs(inventory)
    arguments["expected_revision"] = expected_revision

    with pytest.raises(RevisionConflictError):
        inventory.register(
            identity(name="new-identity"),
            **arguments,
        )


@pytest.mark.parametrize("expected_revision", [0, 2, 100])
def test_stale_transition_revision_rejected(expected_revision):
    inventory = registered()
    arguments = kwargs(inventory)
    arguments["expected_revision"] = expected_revision

    with pytest.raises(RevisionConflictError):
        inventory.transition(
            identity_key(identity()),
            L.VERIFIED,
            **arguments,
        )


@pytest.mark.parametrize(
    "bad", [True, False, None, "1", 1.0, -1, MAX_REVISION + 1]
)
def test_invalid_expected_revision(bad):
    inventory = registered()
    arguments = kwargs(inventory)
    arguments["expected_revision"] = bad

    with pytest.raises(ValueError):
        inventory.transition(
            identity_key(identity()),
            L.VERIFIED,
            **arguments,
        )


@pytest.mark.parametrize(
    "bad", [None, True, 1, "identity-1", ("issuer-1", "identity-1")]
)
def test_invalid_lookup_keys(bad):
    inventory = registered()

    with pytest.raises(InventoryError):
        inventory.get(bad)

    with pytest.raises(InventoryError):
        inventory.contains(bad)


@pytest.mark.parametrize(
    "bad", [None, True, 1, "identity-1", {}]
)
def test_invalid_registration_reference(bad):
    inventory = IdentityInventory()

    with pytest.raises(InventoryError):
        inventory.register(bad, **kwargs(inventory))


@pytest.mark.parametrize(
    "bad", ["ACTIVE", "VERIFIED", None, True, False, 1]
)
def test_invalid_transition_type(bad):
    with pytest.raises(InvalidTransitionError):
        transition(registered(), bad)


@pytest.mark.parametrize(
    "field", ["actor_reference", "reason_reference"]
)
@pytest.mark.parametrize(
    "bad", ["", " ", None, True, "a/b", "a" * 129, "a\nb"]
)
def test_invalid_operation_references(field, bad):
    inventory = registered()
    arguments = kwargs(inventory)
    arguments[field] = bad

    with pytest.raises(ValueError):
        inventory.transition(
            identity_key(identity()),
            L.VERIFIED,
            **arguments,
        )


@pytest.mark.parametrize(
    "bad",
    [
        None,
        True,
        "2026-01-01",
        datetime(2026, 1, 1),
        datetime(
            2026, 1, 1,
            tzinfo=timezone(timedelta(hours=5)),
        ),
    ],
)
def test_invalid_operation_time(bad):
    inventory = registered()
    arguments = kwargs(inventory)
    arguments["occurred_at"] = bad

    with pytest.raises(ValueError):
        inventory.transition(
            identity_key(identity()),
            L.VERIFIED,
            **arguments,
        )


def test_backward_operation_time_rejected():
    inventory = registered()

    with pytest.raises(InventoryError):
        inventory.transition(
            identity_key(identity()),
            L.VERIFIED,
            **kwargs(inventory, seconds=-1),
        )


def test_transition_timestamp_and_revision():
    inventory = registered()

    result = inventory.transition(
        identity_key(identity()),
        L.VERIFIED,
        **kwargs(inventory, seconds=60),
    )

    entry = result.inventory.entries[0]

    assert entry.registered_at == NOW
    assert entry.updated_at == NOW + timedelta(seconds=60)
    assert entry.revision == 2
    assert result.event.occurred_at == entry.updated_at


def test_transition_preserves_identity_fields():
    inventory = registered()
    before = inventory.entries[0].identity
    updated = transition(inventory, L.VERIFIED).inventory
    after = updated.entries[0].identity

    assert after.identity_id == before.identity_id
    assert after.issuer_reference == before.issuer_reference
    assert after.category is before.category


@pytest.mark.parametrize(
    "terminal", [L.REVOKED, L.EXPIRED, L.RETIRED]
)
def test_terminal_state_cannot_restore_access(terminal):
    inventory = at_state(terminal)

    with pytest.raises(InvalidTransitionError):
        transition(inventory, L.ACTIVE)

    with pytest.raises(DuplicateIdentityError):
        inventory.register(
            identity(), **kwargs(inventory)
        )


def test_retired_identity_remains_in_inventory():
    inventory = at_state(L.RETIRED)
    assert inventory.contains(identity_key(identity()))
    assert len(inventory.entries) == 1


def test_unrelated_identity_preserved():
    inventory = registered()

    inventory = inventory.register(
        identity(name="identity-2"),
        **kwargs(inventory),
    ).inventory

    second = inventory.get(
        IdentityKey("issuer-1", "identity-2")
    )

    updated = transition(inventory, L.VERIFIED).inventory

    assert updated.get(second.key) is second


def test_mutable_inventory_container_rejected():
    with pytest.raises(InventoryError):
        IdentityInventory(entries=[])


def test_invalid_inventory_entry_rejected():
    with pytest.raises(InventoryError):
        IdentityInventory(entries=("identity",))


def test_duplicate_inventory_key_rejected():
    inventory = registered()
    entry = inventory.entries[0]

    with pytest.raises(DuplicateIdentityError):
        replace(inventory, entries=(entry, entry))


def test_noncanonical_inventory_rejected():
    inventory = registered()

    inventory = inventory.register(
        identity(name="identity-2"),
        **kwargs(inventory),
    ).inventory

    with pytest.raises(InventoryError):
        replace(
            inventory,
            entries=tuple(reversed(inventory.entries)),
        )


def test_missing_latest_event_rejected():
    with pytest.raises(InventoryError):
        replace(registered(), last_event=None)


def test_invalid_empty_inventory_rejected():
    with pytest.raises(InventoryError):
        IdentityInventory(revision=1)


def test_future_entry_revision_rejected():
    inventory = registered()
    entry = replace(inventory.entries[0], revision=2)

    with pytest.raises(InventoryError):
        replace(inventory, entries=(entry,))


def test_latest_event_revision_conflict_rejected():
    inventory = registered()
    event = replace(inventory.last_event, revision=2)

    with pytest.raises(InventoryError):
        replace(inventory, last_event=event)


def test_invalid_entry_time_order_rejected():
    entry = registered().entries[0]

    with pytest.raises(InventoryError):
        replace(
            entry,
            updated_at=NOW-timedelta(seconds=1),
        )


def test_invalid_registration_event_rejected():
    inventory = registered()

    with pytest.raises(InventoryError):
        replace(
            inventory.last_event,
            resulting_lifecycle=L.ACTIVE,
        )


def test_invalid_transition_event_rejected():
    inventory = at_state(L.VERIFIED)

    with pytest.raises(InvalidTransitionError):
        replace(
            inventory.last_event,
            previous_lifecycle=L.REVOKED,
            resulting_lifecycle=L.ACTIVE,
        )


def test_mismatched_event_and_snapshot_rejected():
    inventory = registered()
    later = transition(inventory, L.VERIFIED)

    with pytest.raises(InventoryError):
        InventoryUpdate(inventory, later.event)


def test_inventory_update_is_reference_only():
    inventory = registered()
    result = transition(inventory, L.VERIFIED)

    assert result.inventory.authenticated_inventory is False
    assert result.inventory.operational_execution_authorized is False
    assert result.event.actor_authenticated is False
    assert result.event.operational_execution_authorized is False
    assert result.operational_execution_authorized is False


@pytest.mark.parametrize(
    "object_factory,field,value",
    [
        (registered, "revision", 2),
        (
            lambda: registered().entries[0],
            "revision", 2,
        ),
        (
            lambda: registered().last_event,
            "actor_reference", "changed",
        ),
        (
            lambda: identity_key(identity()),
            "identity_id", "changed",
        ),
        (
            lambda: transition(registered(), L.VERIFIED),
            "event", None,
        ),
    ],
)
def test_immutable_reference_models(object_factory, field, value):
    with pytest.raises(FrozenInstanceError):
        setattr(object_factory(), field, value)


def test_transition_matrix_cannot_be_mutated():
    with pytest.raises(TypeError):
        ALLOWED_TRANSITIONS[L.REVOKED] = frozenset({L.ACTIVE})


def test_revision_limit_fails_closed():
    inventory = registered()
    entry = replace(
        inventory.entries[0],
        revision=MAX_REVISION,
    )
    event = replace(
        inventory.last_event,
        revision=MAX_REVISION,
    )

    exhausted = replace(
        inventory,
        entries=(entry,),
        revision=MAX_REVISION,
        last_event=event,
    )

    with pytest.raises(InventoryError):
        transition(exhausted, L.VERIFIED)


def test_snapshot_branching_does_not_change_original():
    inventory = registered()

    first = transition(inventory, L.VERIFIED)
    second = transition(inventory, L.REVOKED)

    assert first.inventory.entries[0].identity.lifecycle is L.VERIFIED
    assert second.inventory.entries[0].identity.lifecycle is L.REVOKED
    assert inventory.entries[0].identity.lifecycle is L.ENROLLED

    # Immutable reference snapshots do not constitute a
    # shared transactional concurrency-control mechanism.
