
"""Regression tests for reusable isolated performance utilities."""

import json
import os
import subprocess
import sys

from pathlib import Path

import pytest

from scripts.benchmark_event_store import percentile

from scripts.benchmark_layer1_runtime import (
    summarize,
    measure,
    make_observations,
    run_benchmark,
)


ROOT = Path(__file__).resolve().parents[1]

SCRIPT = ROOT / "scripts/benchmark_layer1_runtime.py"


@pytest.mark.parametrize(
    "percent,expected",
    [(50, 2), (95, 4), (99, 4), (100, 4)],
)
def test_eventstore_percentile_compatibility(percent, expected):
    assert percentile([4, 1, 3, 2], percent) == expected


@pytest.mark.parametrize(
    "values",
    [
        [],
        [-1.0],
        [float("nan")],
        [float("inf")],
    ],
)
def test_invalid_latency_rejected(values):
    with pytest.raises(ValueError):
        summarize(values, 1.0, 0.0)


@pytest.mark.parametrize(
    "elapsed",
    [0.0, -1.0, float("nan"), float("inf")],
)
def test_invalid_elapsed_rejected(elapsed):
    with pytest.raises(ValueError):
        summarize([0.001], elapsed, 0.0)


@pytest.mark.parametrize(
    "cpu",
    [-1.0, float("nan"), float("inf")],
)
def test_invalid_cpu_measurement_rejected(cpu):
    with pytest.raises(ValueError):
        summarize([0.001], 1.0, cpu)


@pytest.mark.parametrize("workers", [1, 2, 4, 8])
def test_measurement_count_and_percentile_order(workers):
    result = measure(lambda: None, 19, workers)

    assert result["operations"] == 19
    assert result["concurrency"] == workers
    assert result["operations_per_second"] > 0

    assert (
        0 <= result["p50_ms"]
        <= result["p95_ms"]
        <= result["p99_ms"]
        <= result["maximum_ms"]
    )


@pytest.mark.parametrize(
    "count,workers",
    [
        (0, 1),
        (-1, 1),
        (100001, 1),
        (True, 1),
        (1, 0),
        (1, 33),
        (1, True),
    ],
)
def test_invalid_measurement_parameters(count, workers):
    with pytest.raises(ValueError):
        measure(lambda: None, count, workers)


def test_synthetic_observation_inventory():
    observations = make_observations()

    assert len(observations) == 7
    assert len({item.domain for item in observations}) == 7

    assert all(
        item.origin.value == "SYNTHETIC"
        and item.component_generation == 0
        for item in observations
    )


def test_fixed_signing_value_removed():
    source = (
        ROOT / "scripts/benchmark_event_store.py"
    ).read_text()

    assert "BENCHMARK_SECRET" not in source
    assert "secrets.token_bytes(32)" in source


@pytest.mark.parametrize("workers", [1, 2])
def test_isolated_runtime_benchmark(tmp_path, workers):
    before = set(tmp_path.iterdir())

    result = run_benchmark(
        tmp_path,
        observations=5,
        requests=3,
        concurrency=[workers],
    )

    assert result["classification"] == (
        "CONTROLLED_SYNTHETIC_BENCHMARK"
    )

    assert result["operational_status_verified"] is False
    assert result["production_database_used"] is False
    assert result["sensor_execution"] is False
    assert result["firewall_mutation"] is False
    assert result["component_inventory_preserved"] is True

    assert len(result["observation_benchmarks"]) == 1
    assert len(result["api_benchmarks"]) == 5

    assert (
        result["observation_benchmarks"][0]["operations"] == 5
    )

    assert all(
        item["operations"] == 3
        for item in result["api_benchmarks"]
    )

    assert set(tmp_path.iterdir()) == before


@pytest.mark.parametrize(
    "arguments",
    [
        ["--observations", "0"],
        ["--requests", "0"],
        ["--concurrency", "0"],
        ["--concurrency", "1", "1"],
        ["--concurrency", "33"],
    ],
)
def test_invalid_command_line_arguments(arguments):
    result = subprocess.run(
        [sys.executable, str(SCRIPT), *arguments],
        capture_output=True,
        text=True,
        timeout=30,
    )

    assert result.returncode == 2


def test_command_line_json_output(tmp_path):
    result = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--observations", "5",
            "--requests", "3",
            "--concurrency", "1",
            "--temporary-root", str(tmp_path),
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )

    payload = json.loads(result.stdout)

    assert payload["component_inventory_preserved"] is True
    assert payload["operational_status_verified"] is False
    assert payload["process_peak_rss_mib"] > 0
