"""Bounded Layer 2 monitoring performance characterization.

Measures isolated ASGI application behavior rather than
production network throughput. Timing and memory figures
are observations, not production service-level guarantees.
"""

import copy
import gc
import json
import math
import statistics
import time
import tracemalloc

import pytest

from fastapi.testclient import TestClient

from test_layer2_monitoring import components
from test_layer2_end_to_end import build_application
from test_layer2_concurrent_monitoring import (
    concurrent_requests,
    validate_snapshot,
    stable_snapshot_equal,
)
from test_layer2_runtime_security import (
    authenticated_payload,
    AUTHORITY_FIELDS,
    ENDPOINT,
)


IDS = (
    "L2-PRIMARY-ACTIVE",
    "L2-PRIMARY-STANDBY",
    "L2-SECONDARY-ACTIVE",
    "L2-SECONDARY-STANDBY",
)


def application_for(count, reverse=False):
    source = components(reverse=reverse)

    return build_application({
        name: source[name]
        for name in IDS[:count]
    })


def registry_snapshot(manager):
    return copy.deepcopy(dict(manager.components))


def metrics(label, **values):
    for value in values.values():
        if isinstance(value, float):
            assert math.isfinite(value)

    print(
        "VYURAX_PERFORMANCE "
        + json.dumps(
            {"measurement": label, **values},
            sort_keys=True,
            allow_nan=False,
        )
    )


def validate_response(response, key, count):
    assert response.status_code == 200
    assert key not in response.text

    assert "no-store" in response.headers.get(
        "Cache-Control", ""
    ).lower()

    snapshot = response.json()
    validate_snapshot(snapshot, count)

    return snapshot


def latency_summary(samples):
    assert samples
    assert all(
        math.isfinite(value) and value >= 0
        for value in samples
    )

    ordered = sorted(samples)
    p95 = ordered[math.ceil(len(ordered)*0.95)-1]

    result = {
        "minimum_ms": round(min(samples), 6),
        "median_ms": round(statistics.median(samples), 6),
        "p95_ms": round(p95, 6),
        "maximum_ms": round(max(samples), 6),
    }

    assert (
        result["minimum_ms"]
        <= result["median_ms"]
        <= result["maximum_ms"]
    )

    assert (
        result["minimum_ms"]
        <= result["p95_ms"]
        <= result["maximum_ms"]
    )

    return result


@pytest.mark.parametrize("count", range(5))
@pytest.mark.parametrize("reverse", [False, True])
def test_sequential_monitoring_latency(count, reverse):
    application = application_for(count, reverse)

    app, key, manager, _ = application
    before = registry_snapshot(manager)
    reference = authenticated_payload(application)

    headers = {"X-API-Key": key}
    samples = []

    with TestClient(app) as client:
        # Warm-up requests are excluded from measurements.
        for _ in range(3):
            response = client.get(ENDPOINT, headers=headers)

            stable_snapshot_equal(
                reference,
                validate_response(response, key, count),
            )

        started = time.perf_counter()

        for _ in range(20):
            request_started = time.perf_counter_ns()

            response = client.get(
                ENDPOINT, headers=headers,
            )

            elapsed = (
                time.perf_counter_ns()-request_started
            )/1_000_000

            samples.append(elapsed)

            stable_snapshot_equal(
                reference,
                validate_response(response, key, count),
            )

        duration = time.perf_counter()-started

    assert duration > 0
    assert len(samples) == 20
    assert dict(manager.components) == before

    metrics(
        "sequential",
        component_count=count,
        reverse=reverse,
        requests=len(samples),
        requests_per_second=round(len(samples)/duration, 3),
        **latency_summary(samples),
    )


@pytest.mark.parametrize("count", [0, 2, 4])
@pytest.mark.parametrize("workers", [2, 4, 8])
@pytest.mark.parametrize("reverse", [False, True])
def test_bounded_concurrent_throughput(count, workers, reverse):
    application = application_for(count, reverse)

    app, key, manager, _ = application
    before = registry_snapshot(manager)
    reference = authenticated_payload(application)

    specifications = [
        ("GET", ENDPOINT, {"X-API-Key": key})
        for _ in range(workers)
    ]

    completed = 0
    samples = []

    started = time.perf_counter()

    for _ in range(3):
        batch_started = time.perf_counter()

        responses = concurrent_requests(
            app, specifications,
        )

        samples.append(
            (time.perf_counter()-batch_started)*1000
        )

        assert len(responses) == workers

        for response in responses:
            snapshot = validate_response(
                response, key, count,
            )

            stable_snapshot_equal(reference, snapshot)
            completed += 1

    duration = time.perf_counter()-started

    assert completed == workers*3
    assert duration > 0
    assert dict(manager.components) == before

    metrics(
        "concurrent",
        component_count=count,
        reverse=reverse,
        workers=workers,
        batches=3,
        requests=completed,
        requests_per_second=round(completed/duration, 3),
        median_batch_ms=round(statistics.median(samples), 6),
        maximum_batch_ms=round(max(samples), 6),
    )


@pytest.mark.parametrize("count", range(5))
def test_response_size_and_shape_stability(count):
    application = application_for(count)

    app, key, manager, _ = application
    before = registry_snapshot(manager)

    sizes = []
    normalized = []

    with TestClient(app) as client:
        for _ in range(12):
            response = client.get(
                ENDPOINT,
                headers={"X-API-Key": key},
            )

            snapshot = validate_response(
                response, key, count,
            )

            sizes.append(len(response.content))

            stable = {
                name: snapshot[name]
                for name in (
                    "component_inventory",
                    "formations",
                    "segmentation",
                    "defensive_mechanisms",
                )
            }

            normalized.append(
                json.dumps(
                    stable,
                    sort_keys=True,
                    separators=(",", ":"),
                )
            )

    assert all(size > 0 for size in sizes)
    assert len(set(normalized)) == 1
    assert dict(manager.components) == before

    metrics(
        "response_size",
        component_count=count,
        requests=12,
        minimum_bytes=min(sizes),
        maximum_bytes=max(sizes),
        stable_sections_bytes=len(normalized[0].encode()),
    )


@pytest.mark.parametrize("count", [0, 4])
def test_python_allocation_characterization(count):
    application = application_for(count)

    app, key, manager, _ = application
    before = registry_snapshot(manager)

    reference = authenticated_payload(application)
    headers = {"X-API-Key": key}

    assert not tracemalloc.is_tracing()

    with TestClient(app) as client:
        for _ in range(3):
            response = client.get(
                ENDPOINT, headers=headers,
            )
            validate_response(response, key, count)

        del response
        gc.collect()

        tracemalloc.start(1)

        try:
            initial, _ = tracemalloc.get_traced_memory()

            for _ in range(20):
                response = client.get(
                    ENDPOINT, headers=headers,
                )

                snapshot = validate_response(
                    response, key, count,
                )

                stable_snapshot_equal(reference, snapshot)

            del response, snapshot
            gc.collect()

            final, peak = tracemalloc.get_traced_memory()

        finally:
            tracemalloc.stop()

    assert initial >= 0
    assert final >= 0
    assert peak >= final
    assert dict(manager.components) == before

    metrics(
        "python_allocations",
        component_count=count,
        requests=20,
        initial_traced_bytes=initial,
        final_traced_bytes=final,
        retained_delta_bytes=final-initial,
        peak_traced_bytes=peak,
    )


@pytest.mark.parametrize("count", [0, 2, 4])
@pytest.mark.parametrize("reverse", [False, True])
def test_repeated_mixed_authentication_workload(count, reverse):
    application = application_for(count, reverse)

    app, key, manager, _ = application
    before = registry_snapshot(manager)

    accepted = 0
    rejected = 0

    started = time.perf_counter()

    with TestClient(app) as client:
        for _ in range(10):
            unauthorized = client.get(
                ENDPOINT,
                headers={"X-API-Key": "invalid"},
            )

            assert unauthorized.status_code == 401
            assert key not in unauthorized.text
            assert "component_inventory" not in unauthorized.json()

            rejected += 1

            authorized = client.get(
                ENDPOINT,
                headers={"X-API-Key": key},
            )

            snapshot = validate_response(
                authorized, key, count,
            )

            for field in AUTHORITY_FIELDS:
                assert snapshot[field] is False

            accepted += 1

    duration = time.perf_counter()-started

    assert accepted == rejected == 10
    assert duration > 0
    assert dict(manager.components) == before

    metrics(
        "mixed_authentication",
        component_count=count,
        reverse=reverse,
        authorized_requests=accepted,
        rejected_requests=rejected,
        requests_per_second=round(
            (accepted+rejected)/duration, 3
        ),
    )
