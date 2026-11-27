import pytest

from backend.app.core.layer_registry import (
    LAYER_REGISTRY,
    get_layer_name,
)


def test_layer_registry_contains_eight_layers():
    assert len(LAYER_REGISTRY) == 8
    assert list(LAYER_REGISTRY.keys()) == list(range(1, 9))


def test_layer_registry_contains_canonical_names():
    assert LAYER_REGISTRY[1] == "External Perimeter Defense"
    assert LAYER_REGISTRY[2] == "Network Segmentation and Traffic Control"
    assert LAYER_REGISTRY[3] == "Identity and Access Security"
    assert LAYER_REGISTRY[4] == "Endpoint and Workload Security"
    assert LAYER_REGISTRY[5] == "Application Security"
    assert LAYER_REGISTRY[6] == "Data Protection and Privacy"
    assert LAYER_REGISTRY[7] == "Privileged Infrastructure Security"
    assert LAYER_REGISTRY[8] == "Critical Asset Protection"


@pytest.mark.parametrize("layer_id", range(1, 9))
def test_get_layer_name_returns_canonical_name(layer_id):
    assert get_layer_name(layer_id) == LAYER_REGISTRY[layer_id]


@pytest.mark.parametrize("layer_id", [0, 9, -1, 1.5, True, "1", None])
def test_get_layer_name_rejects_invalid_layer_id(layer_id):
    with pytest.raises(ValueError):
        get_layer_name(layer_id)


def test_layer_registry_is_immutable():
    with pytest.raises(TypeError):
        LAYER_REGISTRY[1] = "Modified Layer"
