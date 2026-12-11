"""Layer 3 immutable identity inventory and lifecycle references.

The inventory is an offline reference-state model. It performs no
external account, credential or identity-provider operations.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime
from enum import StrEnum
from types import MappingProxyType

from backend.app.models.layer3_identity_models import (
    IdentityLifecycle,
    IdentityReference,
    _identifier,
    _integer,
    _utc,
)


MAX_INVENTORY_ENTRIES = 4096
MAX_REVISION = 2**63 - 1


class InventoryError(ValueError):
    """Invalid or conflicting reference inventory operation."""


class DuplicateIdentityError(InventoryError):
    """Identity key already registered."""


class IdentityNotFoundError(InventoryError):
    """Identity key is absent."""


class RevisionConflictError(InventoryError):
    """The requested snapshot revision is stale."""


class InvalidTransitionError(InventoryError):
    """The requested lifecycle transition is prohibited."""


class InventoryCapacityError(InventoryError):
    """The bounded reference inventory is full."""


class InventoryEventKind(StrEnum):
    REGISTERED = "REGISTERED"
    TRANSITIONED = "TRANSITIONED"


ALLOWED_TRANSITIONS = MappingProxyType({
    IdentityLifecycle.ENROLLED: frozenset({
        IdentityLifecycle.VERIFIED,
        IdentityLifecycle.REVOKED,
        IdentityLifecycle.RETIRED,
    }),
    IdentityLifecycle.VERIFIED: frozenset({
        IdentityLifecycle.ACTIVE,
        IdentityLifecycle.SUSPENDED,
        IdentityLifecycle.REVOKED,
        IdentityLifecycle.EXPIRED,
        IdentityLifecycle.RETIRED,
    }),
    IdentityLifecycle.ACTIVE: frozenset({
        IdentityLifecycle.SUSPENDED,
        IdentityLifecycle.REVOKED,
        IdentityLifecycle.EXPIRED,
        IdentityLifecycle.RETIRED,
    }),
    IdentityLifecycle.SUSPENDED: frozenset({
        IdentityLifecycle.ACTIVE,
        IdentityLifecycle.REVOKED,
        IdentityLifecycle.EXPIRED,
        IdentityLifecycle.RETIRED,
    }),
    IdentityLifecycle.REVOKED: frozenset({
        IdentityLifecycle.RETIRED,
    }),
    IdentityLifecycle.EXPIRED: frozenset({
        IdentityLifecycle.RETIRED,
    }),
    IdentityLifecycle.RETIRED: frozenset(),
})


@dataclass(frozen=True, slots=True, order=True)
class IdentityKey:
    issuer_reference: str
    identity_id: str

    def __post_init__(self):
        _identifier(self.issuer_reference, "issuer_reference")
        _identifier(self.identity_id, "identity_id")


def identity_key(identity: IdentityReference) -> IdentityKey:
    if type(identity) is not IdentityReference:
        raise InventoryError("Invalid identity reference")

    return IdentityKey(
        identity.issuer_reference,
        identity.identity_id,
    )


@dataclass(frozen=True, slots=True)
class InventoryEntry:
    identity: IdentityReference
    registered_at: datetime
    updated_at: datetime
    revision: int

    def __post_init__(self):
        identity_key(self.identity)
        _utc(self.registered_at, "registered_at")
        _utc(self.updated_at, "updated_at")
        _integer(self.revision, 1, MAX_REVISION, "revision")

        if self.updated_at < self.registered_at:
            raise InventoryError("Invalid entry time ordering")

    @property
    def key(self) -> IdentityKey:
        return identity_key(self.identity)


@dataclass(frozen=True, slots=True)
class InventoryEvent:
    kind: InventoryEventKind
    key: IdentityKey
    previous_lifecycle: IdentityLifecycle | None
    resulting_lifecycle: IdentityLifecycle
    revision: int
    occurred_at: datetime
    actor_reference: str
    reason_reference: str

    def __post_init__(self):
        if type(self.kind) is not InventoryEventKind:
            raise InventoryError("Invalid event kind")

        if type(self.key) is not IdentityKey:
            raise InventoryError("Invalid event key")

        if type(self.resulting_lifecycle) is not IdentityLifecycle:
            raise InventoryError("Invalid resulting lifecycle")

        _integer(self.revision, 1, MAX_REVISION, "revision")
        _utc(self.occurred_at, "occurred_at")
        _identifier(self.actor_reference, "actor_reference")
        _identifier(self.reason_reference, "reason_reference")

        if self.kind is InventoryEventKind.REGISTERED:
            if (
                self.previous_lifecycle is not None
                or self.resulting_lifecycle
                    is not IdentityLifecycle.ENROLLED
            ):
                raise InventoryError("Invalid registration event")

        else:
            if (
                type(self.previous_lifecycle) is not IdentityLifecycle
                or self.resulting_lifecycle
                    not in ALLOWED_TRANSITIONS[self.previous_lifecycle]
            ):
                raise InvalidTransitionError(
                    "Invalid lifecycle event"
                )

    @property
    def operational_execution_authorized(self) -> bool:
        return False

    @property
    def actor_authenticated(self) -> bool:
        return False


@dataclass(frozen=True, slots=True)
class IdentityInventory:
    entries: tuple[InventoryEntry, ...] = ()
    revision: int = 0
    capacity: int = MAX_INVENTORY_ENTRIES
    last_event: InventoryEvent | None = None

    def __post_init__(self):
        _integer(self.revision, 0, MAX_REVISION, "revision")
        _integer(
            self.capacity, 1,
            MAX_INVENTORY_ENTRIES, "capacity"
        )

        if type(self.entries) is not tuple:
            raise InventoryError("Entries must be an immutable tuple")

        if len(self.entries) > self.capacity:
            raise InventoryCapacityError("Inventory capacity exceeded")

        if any(
            type(entry) is not InventoryEntry
            for entry in self.entries
        ):
            raise InventoryError("Invalid inventory entry")

        keys = tuple(entry.key for entry in self.entries)

        if len(set(keys)) != len(keys):
            raise DuplicateIdentityError("Duplicate identity key")

        if keys != tuple(sorted(keys)):
            raise InventoryError("Inventory ordering is not canonical")

        if any(
            entry.revision > self.revision
            for entry in self.entries
        ):
            raise InventoryError("Invalid entry revision")

        if len({entry.revision for entry in self.entries}) != len(
            self.entries
        ):
            raise InventoryError("Duplicate entry revision")

        if not self.entries:
            if self.revision != 0 or self.last_event is not None:
                raise InventoryError("Invalid empty inventory")

            return

        if (
            self.revision < len(self.entries)
            or type(self.last_event) is not InventoryEvent
            or self.last_event.revision != self.revision
        ):
            raise InventoryError("Invalid inventory event reference")

        latest = self.get(self.last_event.key)

        if (
            latest.revision != self.revision
            or latest.updated_at != self.last_event.occurred_at
            or latest.identity.lifecycle
                is not self.last_event.resulting_lifecycle
        ):
            raise InventoryError("Latest event does not match entry")

        if any(
            entry.updated_at > self.last_event.occurred_at
            for entry in self.entries
        ):
            raise InventoryError("Invalid inventory time ordering")

    @property
    def operational_execution_authorized(self) -> bool:
        return False

    @property
    def authenticated_inventory(self) -> bool:
        return False

    def get(self, key: IdentityKey) -> InventoryEntry:
        if type(key) is not IdentityKey:
            raise InventoryError("Invalid identity key")

        for entry in self.entries:
            if entry.key == key:
                return entry

        raise IdentityNotFoundError("Identity reference not found")

    def contains(self, key: IdentityKey) -> bool:
        if type(key) is not IdentityKey:
            raise InventoryError("Invalid identity key")

        return any(entry.key == key for entry in self.entries)

    def _next_revision(
        self,
        expected_revision: int,
        occurred_at: datetime,
    ) -> int:
        _integer(
            expected_revision, 0,
            MAX_REVISION, "expected_revision"
        )
        _utc(occurred_at, "occurred_at")

        if expected_revision != self.revision:
            raise RevisionConflictError("Stale inventory revision")

        if self.revision == MAX_REVISION:
            raise InventoryError("Revision limit reached")

        if (
            self.last_event is not None
            and occurred_at < self.last_event.occurred_at
        ):
            raise InventoryError("Non-monotonic operation time")

        return self.revision + 1

    def register(
        self,
        identity: IdentityReference,
        *,
        expected_revision: int,
        occurred_at: datetime,
        actor_reference: str,
        reason_reference: str,
    ) -> InventoryUpdate:
        revision = self._next_revision(
            expected_revision, occurred_at
        )

        key = identity_key(identity)

        if identity.lifecycle is not IdentityLifecycle.ENROLLED:
            raise InventoryError(
                "Registration requires ENROLLED lifecycle"
            )

        if self.contains(key):
            raise DuplicateIdentityError("Identity already registered")

        if len(self.entries) >= self.capacity:
            raise InventoryCapacityError("Inventory capacity reached")

        event = InventoryEvent(
            InventoryEventKind.REGISTERED,
            key,
            None,
            IdentityLifecycle.ENROLLED,
            revision,
            occurred_at,
            actor_reference,
            reason_reference,
        )

        entry = InventoryEntry(
            identity,
            occurred_at,
            occurred_at,
            revision,
        )

        updated = IdentityInventory(
            entries=tuple(sorted(
                (*self.entries, entry),
                key=lambda item: item.key,
            )),
            revision=revision,
            capacity=self.capacity,
            last_event=event,
        )

        return InventoryUpdate(updated, event)

    def transition(
        self,
        key: IdentityKey,
        target: IdentityLifecycle,
        *,
        expected_revision: int,
        occurred_at: datetime,
        actor_reference: str,
        reason_reference: str,
    ) -> InventoryUpdate:
        revision = self._next_revision(
            expected_revision, occurred_at
        )

        entry = self.get(key)

        if type(target) is not IdentityLifecycle:
            raise InvalidTransitionError("Invalid target lifecycle")

        current = entry.identity.lifecycle

        if target not in ALLOWED_TRANSITIONS[current]:
            raise InvalidTransitionError(
                "Prohibited lifecycle transition"
            )

        event = InventoryEvent(
            InventoryEventKind.TRANSITIONED,
            key,
            current,
            target,
            revision,
            occurred_at,
            actor_reference,
            reason_reference,
        )

        updated_entry = replace(
            entry,
            identity=replace(entry.identity, lifecycle=target),
            updated_at=occurred_at,
            revision=revision,
        )

        updated = IdentityInventory(
            entries=tuple(
                updated_entry if item.key == key else item
                for item in self.entries
            ),
            revision=revision,
            capacity=self.capacity,
            last_event=event,
        )

        return InventoryUpdate(updated, event)


@dataclass(frozen=True, slots=True)
class InventoryUpdate:
    inventory: IdentityInventory
    event: InventoryEvent

    def __post_init__(self):
        if (
            type(self.inventory) is not IdentityInventory
            or type(self.event) is not InventoryEvent
            or self.inventory.last_event != self.event
        ):
            raise InventoryError("Invalid inventory update")

    @property
    def operational_execution_authorized(self) -> bool:
        return False
