"""D3 isolated demonstration runtime regression."""

import os

import pytest

from backend.app.demo_runtime import (
    create_demonstration_runtime,
)
from backend.app.core.demo_service import (
    DemonstrationService,
)
from backend.app.core.component_manager import (
    ComponentRole,
    ComponentStatus,
    Formation,
)


@pytest.fixture
def demo_home(tmp_path, monkeypatch):
    home = tmp_path / "private-home"
    home.mkdir(mode=0o700)

    monkeypatch.setenv("HOME", str(home))

    monkeypatch.delenv(
        "VYURAX_EVENT_STORE_PATH",
        raising=False,
    )

    return home


@pytest.fixture
def demo(demo_home):
    return create_demonstration_runtime()


def test_demo_initialization(demo, demo_home):
    assert demo.database_path.is_relative_to(
        demo_home / ".local/share/vyurax-demo"
    )

    assert demo.database_path.is_file()
    assert demo.database_path.stat().st_mode & 0o077 == 0

    assert len(demo.event_secret) == 32
    assert len(demo.monitoring_key) >= 32

    components = tuple(
        demo.runtime.component_manager.components.values()
    )

    assert len(components) == 32

    assert sum(
        item.role == ComponentRole.ACTIVE
        for item in components
    ) == 16

    assert sum(
        item.role == ComponentRole.STANDBY
        for item in components
    ) == 16

    assert all(
        item.status == ComponentStatus.HEALTHY
        for item in components
    )


@pytest.mark.parametrize(
    "formation",
    ["primary", "secondary"],
)
def test_synthetic_compromise(demo, formation):
    manager = demo.runtime.component_manager

    before = {
        key: manager.get_component_snapshot(key)
        for key in manager.components
    }

    result = DemonstrationService(
        demo
    ).inject_compromise(formation)

    assert result.classification == "SYNTHETIC_LABORATORY"
    assert result.operational_authorization is False
    assert result.previous_status == "healthy"
    assert result.current_status == "compromised"

    affected = manager.get_component_snapshot(
        result.component_id
    )

    assert affected.formation == Formation(formation)
    assert affected.layer_id == 1
    assert affected.role == ComponentRole.ACTIVE
    assert affected.status == ComponentStatus.COMPROMISED
    assert affected.config_verified is False

    assert (
        affected.component_generation
        > before[result.component_id].component_generation
    )

    for key, snapshot in before.items():
        if key != result.component_id:
            assert (
                manager.get_component_snapshot(key)
                == snapshot
            )

    assert demo.runtime.event_store.get_recovery_records() == []


@pytest.mark.parametrize(
    "formation",
    ["unknown", "", None],
)
def test_invalid_formation_rejected(demo, formation):
    with pytest.raises(ValueError):
        DemonstrationService(
            demo
        ).inject_compromise(formation)

    assert all(
        item.status == ComponentStatus.HEALTHY
        for item in
        demo.runtime.component_manager.components.values()
    )


def test_duplicate_injection_rejected(demo):
    service = DemonstrationService(demo)

    service.inject_compromise("primary")

    with pytest.raises(RuntimeError):
        service.inject_compromise("secondary")


def test_independent_sessions(demo_home):
    first = create_demonstration_runtime()
    second = create_demonstration_runtime()

    assert first.database_path != second.database_path
    assert first.event_secret != second.event_secret
    assert first.monitoring_key != second.monitoring_key

    DemonstrationService(
        first
    ).inject_compromise("primary")

    assert all(
        item.status == ComponentStatus.HEALTHY
        for item in
        second.runtime.component_manager.components.values()
    )


def test_runtime_overlap_rejected(demo_home, monkeypatch):
    monkeypatch.setenv(
        "VYURAX_EVENT_STORE_PATH",
        str(
            demo_home
            / ".local/share/vyurax-demo/permanent.sqlite3"
        ),
    )

    with pytest.raises(
        RuntimeError,
        match="overlaps",
    ):
        create_demonstration_runtime()
