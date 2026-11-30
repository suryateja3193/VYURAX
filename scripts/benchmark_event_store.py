"""Opt-in EventStore concurrency and write-performance benchmark."""

import argparse
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.app.core.event_manager import EventManager
from backend.app.core.event_store import EventStore


BENCHMARK_SECRET = b"VYURAX-STEP22-BENCHMARK-SECRET-0001"


def percentile(values, percent):
    ordered = sorted(values)
    index = max(0, (len(ordered) * percent + 99) // 100 - 1)
    return ordered[index]


def create_event(manager, sequence):
    return manager.create_event(
        target_formation="secondary",
        layer_id=(sequence % 8) + 1,
        event_type="PERFORMANCE_BENCHMARK",
        severity="INFO",
        component_id=f"benchmark-component-{sequence}",
        payload={"sequence": sequence},
    )


def run_benchmark(database_path, event_count, concurrency, independent):
    stores = [
        EventStore(database_path)
        for _ in range(concurrency if independent else 1)
    ]

    # Prepare and authenticate events outside the measured write interval.
    manager = EventManager("primary", BENCHMARK_SECRET)
    events = [
        create_event(manager, sequence)
        for sequence in range(event_count)
    ]

    def worker(worker_id):
        store = stores[worker_id] if independent else stores[0]
        latencies = []

        for sequence in range(worker_id, event_count, concurrency):
            operation_start = time.perf_counter()
            store.store_outgoing_event(events[sequence])
            latencies.append(time.perf_counter() - operation_start)

        return latencies

    wall_start = time.perf_counter()

    with ThreadPoolExecutor(max_workers=concurrency) as executor:
        results = list(executor.map(worker, range(concurrency)))

    elapsed = time.perf_counter() - wall_start
    latencies = [value for batch in results for value in batch]

    status = stores[0].get_outbox_status()
    persisted = status["pending"]

    if len(latencies) != event_count or persisted != event_count:
        raise RuntimeError(
            f"Persistence verification failed: "
            f"operations={len(latencies)}, pending={persisted}, "
            f"expected={event_count}"
        )

    return {
        "elapsed": elapsed,
        "throughput": event_count / elapsed,
        "p50": percentile(latencies, 50) * 1000,
        "p95": percentile(latencies, 95) * 1000,
        "p99": percentile(latencies, 99) * 1000,
        "persisted": persisted,
    }


def main():
    parser = argparse.ArgumentParser(
        description="Benchmark concurrent EventStore outbox writes."
    )
    parser.add_argument("--events", type=int, default=1000)
    parser.add_argument(
        "--concurrency",
        type=int,
        nargs="+",
        default=[1, 2, 4, 8],
    )
    args = parser.parse_args()

    if args.events < 1:
        parser.error("--events must be at least 1")

    if any(value < 1 for value in args.concurrency):
        parser.error("concurrency values must be at least 1")
        
    if len(set(args.concurrency)) != len(args.concurrency):
    	parser.error("concurrency values must be unique")

    print(f"Events per run: {args.events}")
    print(f"Concurrency levels: {args.concurrency}")
    print("Event generation is excluded from timing.")
    print("Latency: milliseconds; throughput: persisted events/second.")

    with tempfile.TemporaryDirectory(prefix="vyurax-eventstore-") as temp:
        root = Path(temp)

        for concurrency in args.concurrency:
            for independent in (False, True):
                mode = (
                    "independent instances"
                    if independent
                    else "shared instance"
                )
                database = root / (
                    f"{mode.replace(' ', '_')}_{concurrency}.db"
                )

                result = run_benchmark(
                    database,
                    args.events,
                    concurrency,
                    independent,
                )

                print(
                    f"\nMode: {mode} | Threads: {concurrency}\n"
                    f"  Elapsed:   {result['elapsed']:.3f} s\n"
                    f"  Throughput:{result['throughput']:10.2f} events/s\n"
                    f"  p50:       {result['p50']:10.3f} ms\n"
                    f"  p95:       {result['p95']:10.3f} ms\n"
                    f"  p99:       {result['p99']:10.3f} ms\n"
                    f"  Persisted: {result['persisted']}"
                )


if __name__ == "__main__":
    main()
