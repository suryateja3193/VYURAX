"""Offline defensive relationship and evidence regression."""

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from itertools import product

import pytest

from backend.app.core.layer2_zones import (
    Formation,
    ReferenceDecision,
)

from backend.app.core.layer2_membership import (
    MembershipVerificationState as Verification,
)

from backend.app.core.layer2_access_policy import AccessAction

from backend.app.core.layer2_access_binding import (
    EndpointBindingEvidence,
    EndpointBindingReference,
)

from backend.app.core.layer2_threat_lateral import (
    LATERAL_SCHEMA_VERSION,
    MAX_LATERAL_REVISION,
    LateralAssessmentState as State,
    ResourceRelationship as Relationship,
    LateralMovementEvidence,
    LateralMovementReference,
    assess_lateral_movement,
)

from test_layer2_access_policy import NOW, AGE, endpoint

from test_layer2_threat_evidence import fixture as network_fixture

from test_layer2_telemetry_correlation import (
    fixture as resource_fixture,
)


def fixture(
    source_formation=Formation.PRIMARY,
    source_role="ACTIVE",
    source_zone=1,
    destination_formation=Formation.SECONDARY,
    destination_role="STANDBY",
    destination_zone=2,
    action=AccessAction.CONNECT,
):
    network, network_reference = network_fixture(
        source_formation,
        source_role,
        source_zone,
    )

    _, topology, membership, _ = resource_fixture(
        formation=destination_formation,
        role=destination_role,
        zone=destination_zone,
    )

    topology = replace(
        topology,
        observed_at=NOW-timedelta(seconds=3),
    )

    membership = replace(
        membership,
        observed_at=NOW-timedelta(seconds=3),
    )

    source = network.threat.source

    # Resource identifiers must distinguish different synthetic
    # endpoints while preserving genuine same-resource cases.
    #
    # This fixture-only reconciliation does not alter any
    # production identity validation or reference requirements.

    same_endpoint_identity = (
        source.formation == destination_formation
        and source.zone_id == endpoint(
            destination_formation,
            destination_role,
            destination_zone,
        ).zone_id
        and source.component_id == endpoint(
            destination_formation,
            destination_role,
            destination_zone,
        ).component_id
    )

    if same_endpoint_identity:
        destination_resource_id = source.resource_id
    else:
        destination_resource_id = (
            f"synthetic-destination-"
            f"{destination_formation.value}-"
            f"{destination_role}-"
            f"Z{destination_zone:02}"
        )

        if destination_resource_id == source.resource_id:
            destination_resource_id += "-distinct"

    topology = replace(
        topology,
        resource_id=destination_resource_id,
    )

    membership = replace(
        membership,
        resource_id=destination_resource_id,
    )

    destination = replace(
        endpoint(
            destination_formation,
            destination_role,
            destination_zone,
        ),
        resource_id=destination_resource_id,
    )

    threat = replace(
        network.threat,
        destination=destination,
        action=action,
    )

    threat_reference = replace(
        network_reference.threat_reference,
        expected_destination=destination,
        expected_action=action,
    )

    network = replace(
        network,
        threat=threat,
    )

    network_reference = replace(
        network_reference,
        threat_reference=threat_reference,
    )

    destination_evidence = EndpointBindingEvidence(
        topology=topology,
        membership=membership,
    )

    destination_reference = EndpointBindingReference(
        endpoint=destination,
        expected_topology=topology,
        expected_membership_id=membership.membership_id,
        expected_membership_binding=membership.binding_reference,
        expected_membership_generation=membership.membership_generation,
        expected_policy_revision=membership.policy_revision,
        expected_membership_evidence_reference=membership.evidence_reference,
    )

    if source == destination:
        relationship = Relationship.SAME_RESOURCE

    elif source.formation != destination.formation:
        relationship = Relationship.CROSS_FORMATION

    elif source.zone_id != destination.zone_id:
        relationship = Relationship.CROSS_ZONE

    else:
        relationship = Relationship.SAME_ZONE

    evidence = LateralMovementEvidence(
        relationship_id="relationship-one",
        relationship_revision=2,
        network_evidence=network,
        destination_evidence=destination_evidence,
        collected_at=NOW,
    )

    reference = LateralMovementReference(
        relationship_id=evidence.relationship_id,
        expected_revision=2,
        network_reference=network_reference,
        destination_reference=destination_reference,
        expected_relationship=relationship,
        expected_collected_at=NOW,
    )

    return evidence, reference


def assess(value=None, **changes):
    evidence, reference = value or fixture()

    arguments = {
        "reference": reference,
        "evaluated_at": NOW,
        "maximum_age": AGE,
    }

    arguments.update(changes)

    return assess_lateral_movement(
        evidence,
        **arguments,
    )


def denied(result):
    assert result.reference_decision is ReferenceDecision.DENY

    for field in (
        "execution_authorized",
        "communication_authorized",
        "source_authenticated",
        "principal_authenticated",
        "live_telemetry_verified",
        "live_topology_verified",
        "live_resource_ownership_verified",
        "communication_observed",
        "threat_confirmed",
        "lateral_movement_confirmed",
        "automatic_response_authorized",
        "automatic_recovery_authorized",
        "automatic_failover_authorized",
        "firewall_modification_authorized",
    ):
        assert getattr(result, field) is False

    if result.state is not State.CURRENT_REFERENCE:
        assert result.relationship is None
        assert result.reference_consistent is False
        assert result.cross_boundary_indicator is False


ZONE_BINDINGS = tuple(product(Formation, range(1, 7)))


@pytest.mark.parametrize("source", ZONE_BINDINGS)
@pytest.mark.parametrize("destination", ZONE_BINDINGS)
@pytest.mark.parametrize("action", tuple(AccessAction))
def test_directed_zone_action_relationship(
    source, destination, action,
):
    value = fixture(
        source_formation=source[0],
        source_zone=source[1],
        destination_formation=destination[0],
        destination_zone=destination[1],
        action=action,
    )

    result = assess(value)

    assert result.state is State.CURRENT_REFERENCE, result.reason_codes
    assert result.reference_consistent

    if source[0] != destination[0]:
        expected = Relationship.CROSS_FORMATION

    elif source[1] != destination[1]:
        expected = Relationship.CROSS_ZONE

    else:
        expected = Relationship.SAME_ZONE

    assert result.relationship is expected

    assert result.cross_boundary_indicator == (
        expected in {
            Relationship.CROSS_ZONE,
            Relationship.CROSS_FORMATION,
        }
    )

    denied(result)


@pytest.mark.parametrize("formation", tuple(Formation))
@pytest.mark.parametrize("role", ("ACTIVE", "STANDBY"))
@pytest.mark.parametrize("zone", range(1, 7))
def test_same_resource_relationship(formation, role, zone):
    result = assess(fixture(
        source_formation=formation,
        source_role=role,
        source_zone=zone,
        destination_formation=formation,
        destination_role=role,
        destination_zone=zone,
    ))

    assert result.state is State.CURRENT_REFERENCE, result.reason_codes
    assert result.relationship is Relationship.SAME_RESOURCE
    assert result.cross_boundary_indicator is False

    denied(result)


def expected_state(*declared):
    values = {item.value for item in declared}

    if "REJECTED" in values:
        return State.REJECTED

    if "CONFLICTING" in values:
        return State.CONFLICTING

    if "STALE" in values:
        return State.STALE

    if values != {"VERIFIED"}:
        return State.INSUFFICIENT_EVIDENCE

    return State.CURRENT_REFERENCE


@pytest.mark.parametrize("network_state", tuple(Verification))
@pytest.mark.parametrize("topology_state", tuple(Verification))
@pytest.mark.parametrize("membership_state", tuple(Verification))
def test_independent_channel_precedence(
    network_state, topology_state, membership_state,
):
    evidence, reference = fixture()

    network = evidence.network_evidence

    changed_network = replace(
        network,
        threat=replace(
            network.threat,
            verification_state=network_state,
        ),
    )

    supplied = evidence.destination_evidence

    changed_destination = replace(
        supplied,
        topology=replace(
            supplied.topology,
            verification_state=topology_state,
        ),
        membership=replace(
            supplied.membership,
            verification_state=membership_state,
        ),
    )

    result = assess((
        replace(
            evidence,
            network_evidence=changed_network,
            destination_evidence=changed_destination,
        ),
        reference,
    ))

    assert result.state is expected_state(
        network_state,
        topology_state,
        membership_state,
    ), result.reason_codes

    denied(result)


@pytest.mark.parametrize("channel", (
    "all", "topology", "membership",
))
def test_missing_destination_evidence(channel):
    evidence, reference = fixture()

    supplied = evidence.destination_evidence

    changed = (
        None
        if channel == "all"
        else replace(supplied, **{channel: None})
    )

    result = assess((
        replace(evidence, destination_evidence=changed),
        reference,
    ))

    assert result.state is State.INSUFFICIENT_EVIDENCE

    denied(result)


@pytest.mark.parametrize("channel", (
    "topology", "membership",
))
@pytest.mark.parametrize("declared", (
    Verification.REJECTED,
    Verification.CONFLICTING,
    Verification.STALE,
))
def test_missing_network_payload_preserves_destination_state(
    channel, declared,
):
    evidence, reference = fixture()

    supplied = evidence.destination_evidence

    changed_destination = replace(
        supplied,
        **{
            channel: replace(
                getattr(supplied, channel),
                verification_state=declared,
            ),
        },
    )

    result = assess((
        replace(
            evidence,
            network_evidence=replace(
                evidence.network_evidence,
                payload=None,
            ),
            destination_evidence=changed_destination,
        ),
        reference,
    ))

    assert result.state is State(declared.value)

    denied(result)


@pytest.mark.parametrize("channel", (
    "topology", "membership",
))
def test_destination_resource_identity_mismatch(channel):
    evidence, reference = fixture()

    supplied = evidence.destination_evidence

    changed = replace(
        supplied,
        **{
            channel: replace(
                getattr(supplied, channel),
                resource_id="unrelated-resource",
            ),
        },
    )

    result = assess((
        replace(evidence, destination_evidence=changed),
        reference,
    ))

    assert result.state is State.CONFLICTING

    denied(result)


@pytest.mark.parametrize("field", (
    "membership_id",
    "evidence_reference",
    "binding_reference",
))
def test_independent_destination_membership_identity(field):
    evidence, reference = fixture()

    supplied = evidence.destination_evidence

    result = assess((
        replace(
            evidence,
            destination_evidence=replace(
                supplied,
                membership=replace(
                    supplied.membership,
                    **{field: "unrelated-reference"},
                ),
            ),
        ),
        reference,
    ))

    assert result.state is State.CONFLICTING

    denied(result)


@pytest.mark.parametrize("expected", (
    Relationship.SAME_RESOURCE,
    Relationship.SAME_ZONE,
    Relationship.CROSS_ZONE,
))
def test_independent_relationship_conflict(expected):
    evidence, reference = fixture()

    result = assess((
        evidence,
        replace(
            reference,
            expected_relationship=expected,
        ),
    ))

    assert result.state is State.CONFLICTING

    assert (
        "RELATIONSHIP_CLASSIFICATION_MISMATCH"
        in result.reason_codes
    )

    denied(result)


def test_independent_destination_reference_conflict():
    evidence, reference = fixture()

    alternate_evidence, alternate_reference = fixture(
        destination_zone=3,
    )

    result = assess((
        evidence,
        replace(
            reference,
            destination_reference=(
                alternate_reference.destination_reference
            ),
        ),
    ))

    assert result.state is State.CONFLICTING

    assert (
        "INDEPENDENT_DESTINATION_REFERENCE_CONFLICT"
        in result.reason_codes
    )

    denied(result)


def test_missing_action_evidence():
    evidence, reference = fixture()

    network = evidence.network_evidence
    required = reference.network_reference

    result = assess((
        replace(
            evidence,
            network_evidence=replace(
                network,
                threat=replace(
                    network.threat,
                    action=None,
                ),
            ),
        ),
        replace(
            reference,
            network_reference=replace(
                required,
                threat_reference=replace(
                    required.threat_reference,
                    expected_action=None,
                ),
            ),
        ),
    ))

    assert result.state is State.INSUFFICIENT_EVIDENCE
    assert "ACCESS_ACTION_MISSING" in result.reason_codes

    denied(result)


def test_missing_endpoint_is_not_accepted():
    evidence, reference = fixture()

    network = evidence.network_evidence

    result = assess((
        replace(
            evidence,
            network_evidence=replace(
                network,
                threat=replace(
                    network.threat,
                    destination=None,
                ),
            ),
        ),
        reference,
    ))

    assert result.state is State.CONFLICTING

    denied(result)


@pytest.mark.parametrize("revision,expected", (
    (1, State.STALE),
    (2, State.CURRENT_REFERENCE),
    (3, State.CONFLICTING),
    (MAX_LATERAL_REVISION, State.CONFLICTING),
))
def test_relationship_revision(revision, expected):
    evidence, reference = fixture()

    result = assess((
        replace(
            evidence,
            relationship_revision=revision,
        ),
        reference,
    ))

    assert result.state is expected

    denied(result)


def test_relationship_identity_conflict():
    evidence, reference = fixture()

    result = assess((
        replace(
            evidence,
            relationship_id="another-relationship",
        ),
        reference,
    ))

    assert result.state is State.CONFLICTING

    denied(result)


def test_future_relationship_rejected():
    evidence, reference = fixture()
    future = NOW+timedelta(seconds=1)

    result = assess((
        replace(evidence, collected_at=future),
        replace(reference, expected_collected_at=future),
    ))

    assert result.state is State.REJECTED

    denied(result)


def test_relationship_predates_network_evidence():
    evidence, reference = fixture()
    earlier = NOW-timedelta(microseconds=1)

    result = assess((
        replace(evidence, collected_at=earlier),
        replace(reference, expected_collected_at=earlier),
    ))

    assert result.state is State.CONFLICTING

    assert (
        "RELATIONSHIP_PREDATES_NETWORK_EVIDENCE"
        in result.reason_codes
    )

    denied(result)


@pytest.mark.parametrize("channel", (
    "topology", "membership",
))
def test_future_destination_evidence(channel):
    evidence, reference = fixture()

    supplied = evidence.destination_evidence

    changed = replace(
        supplied,
        **{
            channel: replace(
                getattr(supplied, channel),
                observed_at=NOW+timedelta(seconds=1),
            ),
        },
    )

    result = assess((
        replace(evidence, destination_evidence=changed),
        reference,
    ))

    assert result.state is State.REJECTED

    denied(result)


def test_expired_relationship():
    result = assess(
        evaluated_at=NOW+AGE+timedelta(seconds=1),
    )

    assert result.state is State.STALE

    denied(result)


@pytest.mark.parametrize("value", (
    "", " ", "invalid identity",
    "x"*257, "\x00", None, True, 1,
))
def test_invalid_relationship_identity(value):
    evidence, reference = fixture()

    for record in (evidence, reference):
        with pytest.raises(ValueError):
            replace(record, relationship_id=value)


@pytest.mark.parametrize("value", (
    0, -1, True, False, None, "2",
    2.0, MAX_LATERAL_REVISION+1,
))
def test_invalid_relationship_revision(value):
    evidence, reference = fixture()

    with pytest.raises(ValueError):
        replace(evidence, relationship_revision=value)

    with pytest.raises(ValueError):
        replace(reference, expected_revision=value)


@pytest.mark.parametrize("value", (
    0, 2, True, False, None, "1",
))
def test_invalid_schema_version(value):
    evidence, _ = fixture()

    with pytest.raises(ValueError):
        replace(evidence, schema_version=value)


@pytest.mark.parametrize("value", (
    datetime(2026, 1, 1, 12),
    None,
    "2026-01-01T12:00:00Z",
))
def test_invalid_timestamps(value):
    evidence, reference = fixture()

    with pytest.raises(ValueError):
        replace(evidence, collected_at=value)

    with pytest.raises(ValueError):
        replace(reference, expected_collected_at=value)

    with pytest.raises(ValueError):
        assess(evaluated_at=value)


@pytest.mark.parametrize("value", (
    timedelta(0),
    timedelta(seconds=-1),
    timedelta(days=1, microseconds=1),
    None, 60, "60",
))
def test_invalid_maximum_age(value):
    with pytest.raises(ValueError):
        assess(maximum_age=value)


@pytest.mark.parametrize("offset", (-12, -5, 0, 5, 14))
def test_timezone_normalization(offset):
    result = assess(
        evaluated_at=NOW.astimezone(
            timezone(timedelta(hours=offset))
        ),
    )

    assert result == assess()

    denied(result)


@pytest.mark.parametrize("value", (
    True, 1, 0, None, "False",
))
def test_authority_injection_rejected(value):
    evidence, reference = fixture()

    for record in (evidence, reference):
        with pytest.raises(ValueError):
            replace(record, execution_authorized=value)


@pytest.mark.parametrize("field", (
    "execution_authorized",
    "communication_authorized",
    "source_authenticated",
    "principal_authenticated",
    "live_telemetry_verified",
    "live_topology_verified",
    "live_resource_ownership_verified",
    "communication_observed",
    "threat_confirmed",
    "lateral_movement_confirmed",
    "automatic_response_authorized",
    "automatic_recovery_authorized",
    "automatic_failover_authorized",
    "firewall_modification_authorized",
))
def test_result_authority_immutability(field):
    result = assess()

    with pytest.raises((AttributeError, TypeError)):
        setattr(result, field, True)

    assert getattr(result, field) is False


def test_reference_consistency_is_not_attack_confirmation():
    result = assess()

    assert LATERAL_SCHEMA_VERSION == 1
    assert result.state is State.CURRENT_REFERENCE
    assert result.reference_consistent
    assert result.cross_boundary_indicator
    assert result.destination is not None

    denied(result)
