"""Layer 2 immutable security-zone reference architecture.

This module defines logical resource identities only.
It does not provision network resources, authorize
communication, or execute network operations.
"""

from dataclasses import dataclass
from enum import StrEnum
from itertools import product
from types import MappingProxyType


class Formation(StrEnum):
    PRIMARY = "PRIMARY"
    SECONDARY = "SECONDARY"


class ZoneName(StrEnum):
    INGRESS_DMZ = "INGRESS_DMZ"
    USER_ACCESS = "USER_ACCESS"
    APPLICATION_SERVICES = "APPLICATION_SERVICES"
    PROTECTED_RESOURCES = "PROTECTED_RESOURCES"
    MANAGEMENT = "MANAGEMENT"
    QUARANTINE = "QUARANTINE"


class ZoneRestriction(StrEnum):
    RESTRICTED = "RESTRICTED"
    HIGH_RESTRICTION = "HIGH_RESTRICTION"
    PRIVILEGED = "PRIVILEGED"
    ISOLATED = "ISOLATED"


class ReferenceDecision(StrEnum):
    DENY = "DENY"


@dataclass(frozen=True, slots=True)
class SecurityZone:
    zone_id: str
    formation: Formation
    name: ZoneName
    restriction: ZoneRestriction


@dataclass(frozen=True, slots=True)
class ZonePair:
    source_zone: str
    destination_zone: str
    same_formation: bool
    quarantine_related: bool
    decision: ReferenceDecision = ReferenceDecision.DENY


_ZONE_SPECIFICATIONS = (
    (ZoneName.INGRESS_DMZ, ZoneRestriction.RESTRICTED),
    (ZoneName.USER_ACCESS, ZoneRestriction.RESTRICTED),
    (ZoneName.APPLICATION_SERVICES, ZoneRestriction.RESTRICTED),
    (
        ZoneName.PROTECTED_RESOURCES,
        ZoneRestriction.HIGH_RESTRICTION,
    ),
    (ZoneName.MANAGEMENT, ZoneRestriction.PRIVILEGED),
    (ZoneName.QUARANTINE, ZoneRestriction.ISOLATED),
)


def _build_zones():
    zones = {}

    for formation in Formation:
        for number, (name, restriction) in enumerate(
            _ZONE_SPECIFICATIONS, 1
        ):
            zone_id = f"L2-{formation.value}-Z{number:02d}"

            zones[zone_id] = SecurityZone(
                zone_id=zone_id,
                formation=formation,
                name=name,
                restriction=restriction,
            )

    return zones


SECURITY_ZONES = MappingProxyType(_build_zones())

LAYER2_COMPONENT_IDENTITIES = frozenset(
    f"L2-{formation.value}-{suffix}"
    for formation in Formation
    for suffix in ("ACTIVE", "STANDBY")
)

# Identifier suffixes do not determine current component roles.
# Zone identities are not additional defensive components.


def get_security_zone(zone_id: str) -> SecurityZone:
    if type(zone_id) is not str:
        raise TypeError("Zone identity must be a string.")

    try:
        return SECURITY_ZONES[zone_id]
    except KeyError:
        raise ValueError("Unknown security-zone identity.") from None


def get_formation_zones(
    formation: Formation | str,
) -> tuple[SecurityZone, ...]:
    if not isinstance(formation, (str, Formation)):
        raise TypeError("Invalid formation identity type.")

    formation = Formation(formation)

    return tuple(
        zone
        for zone in SECURITY_ZONES.values()
        if zone.formation == formation
    )


def get_component_formation(component_id: str) -> Formation:
    if type(component_id) is not str:
        raise TypeError("Component identity must be a string.")

    if component_id not in LAYER2_COMPONENT_IDENTITIES:
        raise ValueError("Unknown Layer 2 component identity.")

    return Formation(component_id.split("-")[1])


def component_matches_zone(
    component_id: str,
    zone_id: str,
) -> bool:
    component_formation = get_component_formation(component_id)
    zone = get_security_zone(zone_id)

    return component_formation == zone.formation


def describe_zone_pair(
    source_zone: str,
    destination_zone: str,
) -> ZonePair:
    source = get_security_zone(source_zone)
    destination = get_security_zone(destination_zone)

    return ZonePair(
        source_zone=source.zone_id,
        destination_zone=destination.zone_id,
        same_formation=source.formation == destination.formation,
        quarantine_related=(
            source.name == ZoneName.QUARANTINE
            or destination.name == ZoneName.QUARANTINE
        ),
    )


DEFAULT_DENY_MATRIX = MappingProxyType({
    (source, destination): describe_zone_pair(
        source, destination
    )
    for source, destination in product(
        SECURITY_ZONES, repeat=2
    )
})


def reference_decision(
    source_zone: str,
    destination_zone: str,
) -> ReferenceDecision:
    """Return a deny-only reference decision, never permission."""

    try:
        get_security_zone(source_zone)
        get_security_zone(destination_zone)
    except (TypeError, ValueError):
        return ReferenceDecision.DENY

    return DEFAULT_DENY_MATRIX[
        (source_zone, destination_zone)
    ].decision
