from dataclasses import FrozenInstanceError
from itertools import product

import pytest

from backend.app.core.layer2_zones import (
    DEFAULT_DENY_MATRIX,
    LAYER2_COMPONENT_IDENTITIES,
    SECURITY_ZONES,
    Formation,
    ReferenceDecision,
    ZoneName,
    ZoneRestriction,
    component_matches_zone,
    describe_zone_pair,
    get_component_formation,
    get_formation_zones,
    get_security_zone,
    reference_decision,
)


FORMATIONS = ("PRIMARY", "SECONDARY")

EXPECTED_ZONES = (
    ("INGRESS_DMZ", "RESTRICTED"),
    ("USER_ACCESS", "RESTRICTED"),
    ("APPLICATION_SERVICES", "RESTRICTED"),
    ("PROTECTED_RESOURCES", "HIGH_RESTRICTION"),
    ("MANAGEMENT", "PRIVILEGED"),
    ("QUARANTINE", "ISOLATED"),
)

ZONE_IDS = tuple(
    f"L2-{formation}-Z{number:02d}"
    for formation in FORMATIONS
    for number in range(1, 7)
)

COMPONENT_IDS = tuple(
    f"L2-{formation}-{suffix}"
    for formation in FORMATIONS
    for suffix in ("ACTIVE", "STANDBY")
)


def test_exact_security_zone_inventory():
    assert len(SECURITY_ZONES) == 12
    assert set(SECURITY_ZONES) == set(ZONE_IDS)


@pytest.mark.parametrize("formation", FORMATIONS)
@pytest.mark.parametrize(
    "number,specification",
    tuple(enumerate(EXPECTED_ZONES, 1)),
)
def test_exact_zone_contract(formation, number, specification):
    identity = f"L2-{formation}-Z{number:02d}"

    zone = get_security_zone(identity)

    assert zone.zone_id == identity
    assert zone.formation == Formation(formation)
    assert zone.name == ZoneName(specification[0])
    assert zone.restriction == ZoneRestriction(specification[1])


@pytest.mark.parametrize("formation", FORMATIONS)
def test_independent_formation_zone_inventory(formation):
    zones = get_formation_zones(formation)

    assert len(zones) == 6
    assert all(zone.formation == formation for zone in zones)


def test_zone_registry_is_immutable():
    with pytest.raises(TypeError):
        SECURITY_ZONES["UNAUTHORIZED"] = None


@pytest.mark.parametrize("zone_id", ZONE_IDS)
def test_zone_identity_is_immutable(zone_id):
    zone = get_security_zone(zone_id)

    with pytest.raises(FrozenInstanceError):
        zone.zone_id = "CHANGED"


def test_component_identity_inventory():
    assert len(LAYER2_COMPONENT_IDENTITIES) == 4
    assert LAYER2_COMPONENT_IDENTITIES == frozenset(COMPONENT_IDS)


@pytest.mark.parametrize("component_id", COMPONENT_IDS)
def test_component_formation(component_id):
    assert get_component_formation(component_id).value == (
        component_id.split("-")[1]
    )


@pytest.mark.parametrize("component_id", COMPONENT_IDS)
@pytest.mark.parametrize("zone_id", ZONE_IDS)
def test_component_zone_formation_boundary(component_id, zone_id):
    expected = component_id.split("-")[1] == zone_id.split("-")[1]

    assert component_matches_zone(component_id, zone_id) is expected


def test_default_deny_matrix_inventory():
    assert len(DEFAULT_DENY_MATRIX) == 144
    assert set(DEFAULT_DENY_MATRIX) == set(
        product(ZONE_IDS, repeat=2)
    )


@pytest.mark.parametrize("source,destination", tuple(product(ZONE_IDS, repeat=2)))
def test_every_directed_pair_defaults_to_deny(source, destination):
    pair = describe_zone_pair(source, destination)

    assert pair.source_zone == source
    assert pair.destination_zone == destination
    assert pair.decision is ReferenceDecision.DENY

    assert reference_decision(source, destination) is (
        ReferenceDecision.DENY
    )

    assert pair.same_formation is (
        source.split("-")[1] == destination.split("-")[1]
    )

    assert pair.quarantine_related is (
        source.endswith("-Z06") or destination.endswith("-Z06")
    )


def test_matrix_classification_counts():
    pairs = tuple(DEFAULT_DENY_MATRIX.values())

    assert sum(pair.same_formation for pair in pairs) == 72
    assert sum(not pair.same_formation for pair in pairs) == 72
    assert sum(pair.quarantine_related for pair in pairs) == 44

    assert sum(
        pair.source_zone == pair.destination_zone
        for pair in pairs
    ) == 12


def test_default_deny_matrix_is_immutable():
    with pytest.raises(TypeError):
        DEFAULT_DENY_MATRIX[("INVALID", "INVALID")] = None


def test_zone_pair_is_immutable():
    pair = describe_zone_pair(ZONE_IDS[0], ZONE_IDS[1])

    with pytest.raises(FrozenInstanceError):
        pair.source_zone = "CHANGED"


INVALID_ZONES = (
    "",
    "UNKNOWN",
    "L1-PRIMARY-Z01",
    "L2-PRIMARY-Z00",
    "L2-PRIMARY-Z07",
    "L2-TERTIARY-Z01",
    "l2-primary-z01",
    " L2-PRIMARY-Z01",
    "L2-PRIMARY-Z01 ",
    None,
    True,
    1,
    [],
    {},
)


@pytest.mark.parametrize("invalid", INVALID_ZONES)
def test_unknown_zone_identity_rejected(invalid):
    with pytest.raises((ValueError, TypeError)):
        get_security_zone(invalid)


@pytest.mark.parametrize("invalid", INVALID_ZONES)
def test_unknown_source_defaults_to_deny(invalid):
    assert reference_decision(invalid, ZONE_IDS[0]) is (
        ReferenceDecision.DENY
    )


@pytest.mark.parametrize("invalid", INVALID_ZONES)
def test_unknown_destination_defaults_to_deny(invalid):
    assert reference_decision(ZONE_IDS[0], invalid) is (
        ReferenceDecision.DENY
    )


@pytest.mark.parametrize(
    "invalid",
    (
        "",
        "PRIMARY",
        "L1-PRIMARY-ACTIVE",
        "L2-TERTIARY-ACTIVE",
        "L2-PRIMARY-Z01",
        None,
        True,
        [],
        {},
    ),
)
def test_invalid_component_identity_rejected(invalid):
    with pytest.raises((ValueError, TypeError)):
        get_component_formation(invalid)


@pytest.mark.parametrize(
    "invalid",
    ("", "UNKNOWN", "primary", None, True, [], {}),
)
def test_unknown_formation_rejected(invalid):
    with pytest.raises((ValueError, TypeError)):
        get_formation_zones(invalid)
