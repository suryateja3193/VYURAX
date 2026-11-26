
from threading import RLock
from typing import Iterable, Iterator


class EventQueue:
    """
    Thread-safe in-memory queue for outgoing security events.

    Events are retained after delivery so failed deliveries can
    be retried and existing event history remains accessible.
    """

    def __init__(self):
        self._events: list[object] = []
        self._lock = RLock()

    def append(self, event: object) -> None:
        """Append one event safely."""
        with self._lock:
            self._events.append(event)

    def extend(self, events: Iterable[object]) -> None:
        """Append multiple events without nested queue locks."""
        new_events = list(events)

        with self._lock:
            self._events.extend(new_events)

    def snapshot(self) -> list[object]:
        """Return a consistent shallow snapshot of queued events."""
        with self._lock:
            return list(self._events)

    def __len__(self) -> int:
        with self._lock:
            return len(self._events)

    def __getitem__(self, index):
        with self._lock:
            return self._events[index]

    def __contains__(self, event: object) -> bool:
        with self._lock:
            return event in self._events

    def __iter__(self) -> Iterator[object]:
        """Iterate over a stable snapshot."""
        return iter(self.snapshot())

    def __eq__(self, other: object) -> bool:
        if isinstance(other, EventQueue):
            return self.snapshot() == other.snapshot()

        if isinstance(other, list):
            return self.snapshot() == other

        return NotImplemented
