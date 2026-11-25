
import pytest

from backend.app.core.rotation_coordinator import (
    RotationCoordinator,
    RotationDirection,
)


@pytest.fixture
def coordinator():
    return RotationCoordinator()


def test_primary_initial_state(coordinator):
    state = coordinator.get_state("primary")

    assert state.formation == "Chakravyuham"
    assert state.direction == RotationDirection.CLOCKWISE
    assert state.current_layer == 1


def test_secondary_initial_state(coordinator):
    state = coordinator.get_state("secondary")

    assert state.formation == "Chakrashakata"
    assert state.direction == RotationDirection.ANTICLOCKWISE
    assert state.current_layer == 8


def test_primary_rotation_sequence(coordinator):
    expected = [2, 3, 4, 5, 6, 7, 8, 1]

    actual = [
        coordinator.advance("primary")
        for _ in range(8)
    ]

    assert actual == expected


def test_secondary_rotation_sequence(coordinator):
    expected = [7, 6, 5, 4, 3, 2, 1, 8]

    actual = [
        coordinator.advance("secondary")
        for _ in range(8)
    ]

    assert actual == expected


def test_formations_rotate_independently(coordinator):
    coordinator.advance("primary")

    assert coordinator.get_state("primary").current_layer == 2
    assert coordinator.get_state("secondary").current_layer == 8


def test_cycle_count_increments(coordinator):
    for _ in range(8):
        coordinator.advance("primary")

    assert coordinator.get_state("primary").current_layer == 1
    assert coordinator.get_state("primary").cycle_count == 1


def test_reset_affects_only_selected_formation(coordinator):
    coordinator.advance("primary")
    coordinator.advance("secondary")

    coordinator.reset("primary")

    assert coordinator.get_state("primary").current_layer == 1
    assert coordinator.get_state("primary").cycle_count == 0

    assert coordinator.get_state("secondary").current_layer == 7


def test_unknown_formation_is_rejected(coordinator):
    with pytest.raises(ValueError):
        coordinator.advance("unknown")

