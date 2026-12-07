
"""Opt-in, isolated Layer 1 advisory runtime benchmark.

Measures in-process API handling and synthetic observation processing.
Does not establish live sensor, network, firewall or recovery performance.
"""

import argparse
import json
import math
import os
import resource
import secrets
import statistics
import sys
import tempfile
import time

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


from fastapi.testclient import TestClient

from backend.app.runtime import create_runtime_app

from backend.app.core.runtime_observation_integration import (
    ObservationDomain,
    ObservationOrigin,
    ObservationState,
    RuntimeObservation,
    RuntimeObservationIntegrationService,
    MAX_OBSERVATION_AGE,
)


API = "/api/v1/monitoring"


def summarize(latencies, elapsed, cpu_seconds):
    if not latencies:
        raise ValueError("Latency inventory must not be empty.")

    if not math.isfinite(elapsed) or elapsed <= 0:
        raise ValueError("Invalid elapsed time.")

    if not math.isfinite(cpu_seconds) or cpu_seconds < 0:
        raise ValueError("Invalid CPU time.")

    if any(
        not math.isfinite(value) or value < 0
        for value in latencies
    ):
        raise ValueError("Invalid latency measurement.")

    ordered = sorted(latencies)

    def percentile(percent):
        index = math.ceil(len(ordered) * percent / 100) - 1
        return ordered[max(index, 0)] * 1000

    return {
        "operations": len(ordered),
        "elapsed_seconds": elapsed,
        "operations_per_second": len(ordered) / elapsed,
        "mean_ms": statistics.mean(ordered) * 1000,
        "p50_ms": percentile(50),
        "p95_ms": percentile(95),
        "p99_ms": percentile(99),
        "maximum_ms": ordered[-1] * 1000,
        "cpu_seconds": cpu_seconds,
        "process_cpu_percent": cpu_seconds / elapsed * 100,
    }


def measure(operation, count, concurrency):
    if type(count) is not int or not 1 <= count <= 100000:
        raise ValueError("Invalid operation count.")

    if type(concurrency) is not int or not 1 <= concurrency <= 32:
        raise ValueError("Invalid concurrency.")

    def worker(index):
        values = []

        for _ in range(index, count, concurrency):
            started = time.perf_counter()
            operation()
            values.append(time.perf_counter() - started)

        return values

    cpu_start = time.process_time()
    wall_start = time.perf_counter()

    with ThreadPoolExecutor(max_workers=concurrency) as executor:
        batches = list(executor.map(worker, range(concurrency)))

    elapsed = time.perf_counter() - wall_start
    cpu_seconds = time.process_time() - cpu_start

    latencies = [
        value
        for batch in batches
        for value in batch
    ]

    if len(latencies) != count:
        raise RuntimeError("Incomplete benchmark operation inventory.")

    result = summarize(latencies, elapsed, cpu_seconds)

    result["concurrency"] = concurrency

    return result


def make_observations():
    observed = datetime.now(timezone.utc)

    return tuple(
        RuntimeObservation(
            domain=domain,
            origin=ObservationOrigin.SYNTHETIC,
            state=ObservationState.EVIDENCE_CONSISTENT,
            formation="primary",
            layer_id=1,
            component_id="L1-PRIMARY-ACTIVE",
            component_generation=0,
            observer_id="benchmark-observer",
            observed_at=observed,
            assessment_digest="a" * 64,
            record_digest="b" * 64,
        )
        for domain in ObservationDomain
    )


def run_benchmark(root, observations, requests, concurrency):
    root = Path(root).resolve()

    if not root.is_dir():
        raise ValueError("Benchmark temporary root does not exist.")

    results = {
        "classification": "CONTROLLED_SYNTHETIC_BENCHMARK",
        "operational_status_verified": False,
        "production_database_used": False,
        "sensor_execution": False,
        "firewall_mutation": False,
        "observation_benchmarks": [],
        "api_benchmarks": [],
    }

    evidence = make_observations()

    evaluated = evidence[0].observed_at + timedelta(seconds=1)

    def evaluate():
        snapshot = RuntimeObservationIntegrationService.evaluate(
            evidence,
            formation="primary",
            layer_id=1,
            component_id="L1-PRIMARY-ACTIVE",
            component_generation=0,
            evaluated_at=evaluated,
            max_age=MAX_OBSERVATION_AGE,
        )

        payload = snapshot.payload()

        if (
            payload["complete"] is not True
            or payload["evidence_authenticated"] is not False
            or payload["operational_execution_authorized"] is not False
        ):
            raise RuntimeError("Observation boundary verification failed.")

        return snapshot.snapshot_id

    evaluate()

    for workers in concurrency:
        results["observation_benchmarks"].append(
            measure(evaluate, observations, workers)
        )

    # No database path is accepted from an existing application.
    # Every invocation creates a fresh private directory.
    with tempfile.TemporaryDirectory(
        prefix="vyurax-layer1-benchmark-",
        dir=root,
    ) as directory:
        database = Path(directory) / "benchmark.sqlite3"

        key = secrets.token_hex(32)

        app = create_runtime_app(
            database_path=database,
            event_shared_secret=secrets.token_bytes(32),
            monitoring_api_key=key,
        )

        with TestClient(app) as client:

            def request(endpoint):
                response = client.get(
                    API + "/" + endpoint,
                    headers={"X-API-Key": key},
                )

                if response.status_code != 200:
                    raise RuntimeError(
                        f"Unexpected API status: {response.status_code}"
                    )

                if response.headers.get("Cache-Control") != "no-store":
                    raise RuntimeError("Missing cache restriction.")

                payload = response.json()

                if endpoint == "layer1":
                    if (
                        payload["observed_components"] != 4
                        or payload["provider_configured"] is not False
                        or payload["evidence_authenticated"] is not False
                        or payload["operational_execution_authorized"]
                            is not False
                    ):
                        raise RuntimeError("Layer 1 boundary mismatch.")

                return payload

            endpoints = (
                "health",
                "overview",
                "components",
                "layer1",
                "acrr",
            )

            def component_state():
                payload = request("components")

                return {
                    scope: payload[scope]["data"]["components"]
                    for scope in ("live", "persisted")
                }

            initial = component_state()

            if any(len(rows) != 32 for rows in initial.values()):
                raise RuntimeError("Unexpected component inventory.")

            for endpoint in endpoints:
                request(endpoint)

                for workers in concurrency:
                    result = measure(
                        lambda: request(endpoint),
                        requests,
                        workers,
                    )

                    result["endpoint"] = endpoint

                    results["api_benchmarks"].append(result)

            if component_state() != initial:
                raise RuntimeError("Benchmark modified component inventory.")

            results["component_inventory_preserved"] = True

    # ru_maxrss is expressed in KiB on the Linux target platform.
    results["process_peak_rss_mib"] = (
        resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024
    )

    results["logical_cpu_count"] = os.cpu_count()

    results["limitations"] = [
        "Synthetic observations only.",
        "API measurements use an in-process TestClient.",
        "No TCP, TLS or production network performance measured.",
        "Thread scheduling and client overhead are included.",
        "Peak RSS is cumulative for this process.",
        "CPU percentage can exceed 100 on multiple CPU cores.",
        "No production performance guarantee.",
    ]

    return results


def main():
    parser = argparse.ArgumentParser(
        description="Benchmark isolated Layer 1 advisory processing."
    )

    parser.add_argument(
        "--observations", type=int, default=1000
    )

    parser.add_argument(
        "--requests", type=int, default=100
    )

    parser.add_argument(
        "--concurrency",
        type=int,
        nargs="+",
        default=[1, 2, 4],
    )

    parser.add_argument(
        "--temporary-root",
        type=Path,
        default=Path(tempfile.gettempdir()),
    )

    args = parser.parse_args()

    if not 1 <= args.observations <= 100000:
        parser.error("Invalid observation count.")

    if not 1 <= args.requests <= 10000:
        parser.error("Invalid request count.")

    if any(not 1 <= value <= 32 for value in args.concurrency):
        parser.error("Invalid concurrency.")

    if len(set(args.concurrency)) != len(args.concurrency):
        parser.error("Concurrency values must be unique.")

    result = run_benchmark(
        args.temporary_root,
        args.observations,
        args.requests,
        args.concurrency,
    )

    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
