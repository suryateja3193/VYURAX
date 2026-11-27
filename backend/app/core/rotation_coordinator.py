
from dataclasses import dataclass, replace
from enum import Enum
from threading import RLock


class RotationDirection(str, Enum):
    CLOCKWISE = "clockwise"
    ANTICLOCKWISE = "anticlockwise"


@dataclass
class FormationState:
    formation: str
    direction: RotationDirection
    layer_sequence: tuple[int, ...]
    current_index: int = 0
    cycle_count: int = 0

    @property
    def current_layer(self) -> int:
        return self.layer_sequence[self.current_index]


class RotationCoordinator:
    """
    Coordinates the logical rotation of VYURAX formations.

    Primary:
        Chakravyuham - Clockwise - Layers 1 to 8.

    Secondary:
        Chakrashakata - Anticlockwise - Layers 8 to 1.

    This module controls logical coordination order only.
    It does not reroute network traffic or change security policies.
    """

    def __init__(self):
        self._lock = RLock()

        self._formations = {
            "primary": FormationState(
                formation="Chakravyuham",
                direction=RotationDirection.CLOCKWISE,
                layer_sequence=tuple(range(1, 9)),
            ),
            "secondary": FormationState(
                formation="Chakrashakata",
                direction=RotationDirection.ANTICLOCKWISE,
                layer_sequence=tuple(range(8, 0, -1)),
            ),
        }

    def _get_internal_state(self, formation: str) -> FormationState:
        """Retrieve an internal formation state while holding the lock."""

        if (
            not isinstance(formation, str)
            or formation not in self._formations
        ):
            raise ValueError(
                f"Unknown formation: {formation}"
            )

        return self._formations[formation]

    def get_state(self, formation: str) -> FormationState:
        """Return a defensive snapshot of the current coordination state."""

        with self._lock:
            state = self._get_internal_state(formation)
            return replace(state)

    def advance(self, formation: str) -> int:
        """
        Advance one step in the selected formation's sequence.

        Returns the newly selected layer.
        """

        with self._lock:
            state = self._get_internal_state(formation)

            next_index = state.current_index + 1

            if next_index >= len(state.layer_sequence):
                next_index = 0
                state.cycle_count += 1

            state.current_index = next_index

            return state.current_layer

    def reset(self, formation: str) -> None:
        """Reset one formation without affecting the other."""

        with self._lock:
            state = self._get_internal_state(formation)

            state.current_index = 0
            state.cycle_count = 0

    def get_all_states(self) -> dict:
        """Return a consistent snapshot of both formation states."""

        with self._lock:
            return {
                name: {
                    "formation": state.formation,
                    "direction": state.direction.value,
                    "current_layer": state.current_layer,
                    "layer_sequence": state.layer_sequence,
                    "cycle_count": state.cycle_count,
                }
                for name, state in self._formations.items()
            }
