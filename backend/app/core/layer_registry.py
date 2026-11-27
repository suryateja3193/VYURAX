from types import MappingProxyType


LAYER_REGISTRY = MappingProxyType({
    1: "External Perimeter Defense",
    2: "Network Segmentation and Traffic Control",
    3: "Identity and Access Security",
    4: "Endpoint and Workload Security",
    5: "Application Security",
    6: "Data Protection and Privacy",
    7: "Privileged Infrastructure Security",
    8: "Critical Asset Protection",
})


def get_layer_name(layer_id: int) -> str:
    """Return the canonical name for a VYURAX security layer."""

    if isinstance(layer_id, bool) or not isinstance(layer_id, int):
        raise ValueError("Layer ID must be an integer between 1 and 8.")

    try:
        return LAYER_REGISTRY[layer_id]
    except KeyError:
        raise ValueError(
            "Layer ID must be between 1 and 8."
        ) from None
