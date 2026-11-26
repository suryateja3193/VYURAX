
from threading import Event, Thread
import threading

from backend.app.core.event_queue import EventQueue


def test_event_queue_starts_empty():
    queue = EventQueue()

    assert len(queue) == 0
    assert queue == []


def test_event_queue_append():
    queue = EventQueue()
    event = object()

    queue.append(event)

    assert len(queue) == 1
    assert queue[0] is event
    assert event in queue


def test_event_queue_extend():
    queue = EventQueue()
    events = [object(), object(), object()]

    queue.extend(events)

    assert len(queue) == 3
    assert queue.snapshot() == events


def test_event_queue_iteration_uses_snapshot():
    queue = EventQueue()
    first = object()
    second = object()

    queue.extend([first, second])

    iterator = iter(queue)
    queue.append(object())

    assert list(iterator) == [first, second]
    assert len(queue) == 3


def test_event_queue_equality_with_list():
    queue = EventQueue()
    events = [object(), object()]

    queue.extend(events)

    assert queue == events
    assert queue != []


def test_event_queue_equality_with_another_queue():
    first_queue = EventQueue()
    second_queue = EventQueue()

    events = [object(), object()]

    first_queue.extend(events)
    second_queue.extend(events)

    assert first_queue == second_queue


def test_event_queue_indexing():
    queue = EventQueue()
    events = [object(), object()]

    queue.extend(events)

    assert queue[0] is events[0]
    assert queue[1] is events[1]
    assert queue[-1] is events[1]


def test_event_queue_concurrent_append():
    queue = EventQueue()

    thread_count = 10
    events_per_thread = 100

    def append_events():
        for _ in range(events_per_thread):
            queue.append(object())

    threads = [
        threading.Thread(target=append_events)
        for _ in range(thread_count)
    ]

    for thread in threads:
        thread.start()

    for thread in threads:
        thread.join()

    assert len(queue) == thread_count * events_per_thread



def test_event_queue_opposite_direction_comparison_does_not_deadlock():
    queue_a = EventQueue()
    queue_b = EventQueue()

    queue_a.append("event-a")
    queue_b.append("event-b")

    start = Event()
    results = []

    def compare(first, second):
        start.wait()
        results.append(first == second)

    thread_a = Thread(target=compare, args=(queue_a, queue_b))
    thread_b = Thread(target=compare, args=(queue_b, queue_a))

    thread_a.start()
    thread_b.start()

    start.set()

    thread_a.join(timeout=3)
    thread_b.join(timeout=3)

    assert not thread_a.is_alive()
    assert not thread_b.is_alive()
    assert results == [False, False]


def test_event_queue_cross_extend_does_not_deadlock():
    queue_a = EventQueue()
    queue_b = EventQueue()

    queue_a.append("event-a")
    queue_b.append("event-b")

    start = Event()
    errors = []

    def extend_queue(destination, source):
        try:
            start.wait()
            destination.extend(source)
        except Exception as exc:
            errors.append(exc)

    thread_a = Thread(
        target=extend_queue,
        args=(queue_a, queue_b),
    )

    thread_b = Thread(
        target=extend_queue,
        args=(queue_b, queue_a),
    )

    thread_a.start()
    thread_b.start()

    start.set()

    thread_a.join(timeout=3)
    thread_b.join(timeout=3)

    assert not thread_a.is_alive()
    assert not thread_b.is_alive()
    assert errors == []

    assert len(queue_a) >= 2
    assert len(queue_b) >= 2
