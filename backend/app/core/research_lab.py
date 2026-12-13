"""Minimal local experiment manifest; no host identifiers or credentials."""
import importlib.metadata
import os
import platform
import sqlite3
import sys
import time
from pathlib import Path

PACKAGE_NAMES = ('pytest', 'fastapi', 'uvicorn')
MEMORY_KEYS = ('MemTotal', 'MemAvailable', 'SwapTotal', 'SwapFree')


def parse_memory_kib(text):
    if type(text) is not str or len(text) > 65536:
        raise ValueError('invalid memory inventory')
    result = {}
    for line in text.splitlines():
        key, separator, raw = line.partition(':')
        if key not in MEMORY_KEYS:
            continue
        fields = raw.split()
        if not separator or key in result or len(fields) != 2 or fields[1] != 'kB' or not fields[0].isascii() or not fields[0].isdigit() or len(fields[0]) > 16:
            raise ValueError('invalid memory field')
        result[key] = int(fields[0])
    if set(result) != set(MEMORY_KEYS) or result['MemTotal'] <= 0 or result['MemAvailable'] > result['MemTotal'] or result['SwapFree'] > result['SwapTotal']:
        raise ValueError('incomplete or inconsistent memory inventory')
    return result


def capture_local_manifest():
    """Read allowlisted runtime facts only; Linux lab, not production readiness."""
    with Path('/proc/meminfo').open('r',encoding='ascii') as handle:
        memory = parse_memory_kib(handle.read(65537))
    packages = {}
    for name in PACKAGE_NAMES:
        try:
            packages[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            packages[name] = None
    clock = time.get_clock_info('perf_counter')
    affinity = len(os.sched_getaffinity(0)) if hasattr(os,'sched_getaffinity') else None
    return {'schema_version': 1, 'python': platform.python_version(),
            'python_implementation': sys.implementation.name, 'kernel_release': platform.release(),
            'architecture': platform.machine(), 'sqlite': sqlite3.sqlite_version,
            'logical_cpu_count': os.cpu_count(), 'cpu_affinity_count': affinity,
            'memory_kib': memory, 'packages': packages,
            'clock_monotonic': clock.monotonic, 'clock_adjustable': clock.adjustable,
            'clock_resolution_seconds': clock.resolution,
            'benchmark_executed': False, 'network_isolation_verified': False,
            'operational_execution_authorized': False}
