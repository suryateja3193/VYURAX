"""Permanent Layer 2 access-policy reference regression."""

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from itertools import product

import pytest

from backend.app.core.layer2_zones import (
    Formation,
    ReferenceDecision,
    reference_decision,
)

from backend.app.core.layer2_membership import (
    MembershipVerificationState as Verification,
)

from backend.app.core.layer2_access_policy import (
    ACCESS_POLICY_SCHEMA_VERSION,
    MAX_POLICY_REVISION,
    AccessAction,
    AccessPolicyState,
    AccessEndpoint,
    AccessRequest,
    AccessPolicyObservation,
    AccessPolicyReference,
    assess_access_policy,
)


NOW = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)
EARLIER = NOW-timedelta(seconds=1)
AGE = timedelta(seconds=60)


def endpoint(formation=Formation.PRIMARY, role="ACTIVE", zone=1):
    return AccessEndpoint(
        formation=formation,
        zone_id=f"L2-{formation.value}-Z{zone:02d}",
        component_id=f"L2-{formation.value}-{role}",
        resource_id=f"resource-{formation.value}-{role}-{zone}",
    )


def fixture(source=None, destination=None, action=AccessAction.CONNECT):
    source = source or endpoint()

    destination = destination or endpoint(
        Formation.SECONDARY,
        "STANDBY",
        2,
    )

    request = AccessRequest(
        request_id="request-one",
        principal_id="principal-one",
        source=source,
        destination=destination,
        action=action,
        requested_at=NOW,
        evidence_reference="request-evidence-one",
    )

    observation = AccessPolicyObservation(
        policy_id="policy-one",
        policy_revision=2,
        source=source,
        destination=destination,
        principal_id=request.principal_id,
        action=action,
        evidence_reference="policy-evidence-one",
        observed_at=EARLIER,
        valid_until=NOW+AGE,
        verification_state=Verification.VERIFIED,
    )

    reference = AccessPolicyReference(
        policy_id="policy-one",
        expected_policy_revision=2,
        expected_request_id=request.request_id,
        expected_principal_id=request.principal_id,
        expected_source=source,
        expected_destination=destination,
        expected_action=action,
        expected_policy_evidence_reference=observation.evidence_reference,
        expected_request_evidence_reference=request.evidence_reference,
    )

    return request, observation, reference


def assess(bundle=None, **changes):
    request, observation, reference = bundle or fixture()

    values = {
        "observation": observation,
        "reference": reference,
        "evaluated_at": NOW,
        "maximum_age": AGE,
    }

    values.update(changes)

    return assess_access_policy(request, **values)


def denied(result):
    assert result.reference_decision is ReferenceDecision.DENY

    for field in (
        "execution_authorized",
        "communication_authorized",
        "access_authorized",
        "principal_authenticated",
        "policy_authenticated",
        "live_policy_verified",
        "live_resource_ownership_verified",
        "firewall_modification_authorized",
        "automatic_recovery_authorized",
        "automatic_failover_authorized",
    ):
        assert getattr(result, field) is False


ZONE_BINDINGS = tuple(product(Formation, range(1, 7)))


@pytest.mark.parametrize("source_binding", ZONE_BINDINGS)
@pytest.mark.parametrize("destination_binding", ZONE_BINDINGS)
@pytest.mark.parametrize("action", tuple(AccessAction))
def test_all_zone_pairs_retain_default_deny(
    source_binding, destination_binding, action,
):
    source = endpoint(
        source_binding[0], "ACTIVE", source_binding[1]
    )

    destination = endpoint(
        destination_binding[0],
        "STANDBY",
        destination_binding[1],
    )

    result = assess(fixture(source, destination, action))

    assert result.state is AccessPolicyState.CURRENT_REFERENCE
    assert result.reference_consistent is True

    assert reference_decision(
        source.zone_id,
        destination.zone_id,
    ) is ReferenceDecision.DENY

    denied(result)


@pytest.mark.parametrize("formation", tuple(Formation))
@pytest.mark.parametrize("role", ("ACTIVE", "STANDBY"))
@pytest.mark.parametrize("zone", range(1, 7))
def test_valid_endpoint_binding(formation, role, zone):
    value = endpoint(formation, role, zone)

    assert value.formation is formation
    assert value.resource_ownership_verified is False


@pytest.mark.parametrize("formation", tuple(Formation))
@pytest.mark.parametrize("zone", range(1, 7))
def test_cross_formation_component_rejected(formation, zone):
    other = next(
        item for item in Formation if item is not formation
    )

    value = endpoint(formation, "ACTIVE", zone)

    with pytest.raises(ValueError):
        replace(
            value,
            component_id=f"L2-{other.value}-ACTIVE",
        )


@pytest.mark.parametrize("field,value", (
    ("formation", "PRIMARY"),
    ("zone_id", "L2-PRIMARY-Z00"),
    ("zone_id", "L2-PRIMARY-Z07"),
    ("zone_id", "unknown-zone"),
    ("component_id", "unknown-component"),
    ("component_id", "L1-PRIMARY-ACTIVE"),
    ("resource_id", ""),
    ("resource_id", "contains space"),
    ("resource_id", "x"*257),
    ("resource_id", None),
))
def test_invalid_endpoint(field, value):
    with pytest.raises(ValueError):
        replace(endpoint(), **{field: value})


@pytest.mark.parametrize("field", (
    "request_id",
    "principal_id",
    "evidence_reference",
))
@pytest.mark.parametrize("value", (
    "",
    " ",
    "contains space",
    "\x00",
    "\n",
    "x"*257,
    "nonascii-\u00e9",
    None,
    True,
    1,
))
def test_invalid_request_references(field, value):
    request, _, _ = fixture()

    with pytest.raises(ValueError):
        replace(request, **{field: value})


@pytest.mark.parametrize("value", (
    0, -1, 2, True, False, "1", None, 1.0,
))
def test_invalid_schema_version(value):
    request, _, _ = fixture()

    with pytest.raises(ValueError):
        replace(request, schema_version=value)


@pytest.mark.parametrize("value", (
    0, -1, True, False, None, "2", 2.0,
    MAX_POLICY_REVISION+1,
))
def test_invalid_policy_revision(value):
    _, observation, reference = fixture()

    with pytest.raises(ValueError):
        replace(observation, policy_revision=value)

    with pytest.raises(ValueError):
        replace(reference, expected_policy_revision=value)


@pytest.mark.parametrize("revision", (1, MAX_POLICY_REVISION))
def test_revision_boundaries(revision):
    request, observation, reference = fixture()

    result = assess((
        request,
        replace(observation, policy_revision=revision),
        replace(reference, expected_policy_revision=revision),
    ))

    assert result.reference_consistent
    denied(result)


@pytest.mark.parametrize("value", (
    True, 1, 0, None, "False", "True",
))
def test_explicit_authority_rejected(value):
    request, observation, reference = fixture()

    for record in (request, observation, reference):
        with pytest.raises(ValueError):
            replace(record, execution_authorized=value)


@pytest.mark.parametrize("value", (
    "DENY", "ALLOW", True, None,
))
def test_noncanonical_policy_decisions_rejected(value):
    _, observation, reference = fixture()

    for record in (observation, reference):
        with pytest.raises(ValueError):
            replace(record, reference_decision=value)


@pytest.mark.parametrize("verification", tuple(Verification))
def test_declared_policy_evidence_states(verification):
    request, observation, reference = fixture()

    result = assess((
        request,
        replace(observation, verification_state=verification),
        reference,
    ))

    expected = {
        "VERIFIED": AccessPolicyState.CURRENT_REFERENCE,
        "REJECTED": AccessPolicyState.REJECTED,
        "CONFLICTING": AccessPolicyState.CONFLICTING,
        "STALE": AccessPolicyState.STALE,
    }.get(
        verification.value,
        AccessPolicyState.INSUFFICIENT_EVIDENCE,
    )

    assert result.state is expected
    denied(result)


@pytest.mark.parametrize("field,value,reason", (
    (
        "request_id", "request-two",
        "REQUEST_ID_MISMATCH",
    ),
    (
        "principal_id", "principal-two",
        "REQUEST_PRINCIPAL_MISMATCH",
    ),
    (
        "source", endpoint(zone=3),
        "REQUEST_SOURCE_MISMATCH",
    ),
    (
        "destination", endpoint(zone=4),
        "REQUEST_DESTINATION_MISMATCH",
    ),
    (
        "action", AccessAction.WRITE,
        "REQUEST_ACTION_MISMATCH",
    ),
    (
        "evidence_reference", "different-evidence",
        "REQUEST_EVIDENCE_MISMATCH",
    ),
))
def test_independent_request_reference_conflicts(
    field, value, reason,
):
    request, observation, reference = fixture()

    result = assess((
        replace(request, **{field: value}),
        observation,
        reference,
    ))

    assert result.state is AccessPolicyState.CONFLICTING
    assert reason in result.reason_codes
    denied(result)


@pytest.mark.parametrize("field,value,reason", (
    (
        "policy_id", "policy-two",
        "POLICY_ID_MISMATCH",
    ),
    (
        "principal_id", "principal-two",
        "POLICY_PRINCIPAL_MISMATCH",
    ),
    (
        "source", endpoint(zone=3),
        "POLICY_SOURCE_MISMATCH",
    ),
    (
        "destination", endpoint(zone=4),
        "POLICY_DESTINATION_MISMATCH",
    ),
    (
        "action", AccessAction.WRITE,
        "POLICY_ACTION_MISMATCH",
    ),
    (
        "evidence_reference", "different-evidence",
        "POLICY_EVIDENCE_MISMATCH",
    ),
))
def test_independent_policy_reference_conflicts(
    field, value, reason,
):
    request, observation, reference = fixture()

    result = assess((
        request,
        replace(observation, **{field: value}),
        reference,
    ))

    assert result.state is AccessPolicyState.CONFLICTING
    assert reason in result.reason_codes
    denied(result)


@pytest.mark.parametrize("revision,expected", (
    (1, AccessPolicyState.STALE),
    (2, AccessPolicyState.CURRENT_REFERENCE),
    (3, AccessPolicyState.CONFLICTING),
    (MAX_POLICY_REVISION, AccessPolicyState.CONFLICTING),
))
def test_policy_revision_assessment(revision, expected):
    request, observation, reference = fixture()

    result = assess((
        request,
        replace(observation, policy_revision=revision),
        reference,
    ))

    assert result.state is expected
    denied(result)


@pytest.mark.parametrize("seconds,expected", (
    (-61, AccessPolicyState.STALE),
    (-60, AccessPolicyState.INSUFFICIENT_EVIDENCE),
    (-1, AccessPolicyState.CURRENT_REFERENCE),
    (0, AccessPolicyState.CURRENT_REFERENCE),
    (1, AccessPolicyState.REJECTED),
))
def test_request_chronology(seconds, expected):
    request, observation, reference = fixture()

    result = assess((
        replace(
            request,
            requested_at=NOW+timedelta(seconds=seconds),
        ),
        observation,
        reference,
    ))

    assert result.state is expected
    denied(result)


@pytest.mark.parametrize("seconds,expected", (
    (-61, AccessPolicyState.STALE),
    (-60, AccessPolicyState.CURRENT_REFERENCE),
    (-1, AccessPolicyState.CURRENT_REFERENCE),
    (0, AccessPolicyState.CURRENT_REFERENCE),
    (1, AccessPolicyState.REJECTED),
))
def test_policy_observation_chronology(seconds, expected):
    request, observation, reference = fixture()

    result = assess((
        request,
        replace(
            observation,
            observed_at=NOW+timedelta(seconds=seconds),
        ),
        reference,
    ))

    assert result.state is expected
    denied(result)


@pytest.mark.parametrize("value", (
    timedelta(0),
    timedelta(seconds=-1),
    timedelta(days=1, microseconds=1),
    None,
    60,
    "60",
))
def test_invalid_maximum_age(value):
    with pytest.raises(ValueError):
        assess(maximum_age=value)


@pytest.mark.parametrize("value", (
    datetime(2026, 1, 1, 12),
    None,
    "2026-01-01T12:00:00Z",
))
def test_invalid_timestamps(value):
    request, observation, _ = fixture()

    with pytest.raises(ValueError):
        replace(request, requested_at=value)

    for field in ("observed_at", "valid_until"):
        with pytest.raises(ValueError):
            replace(observation, **{field: value})

    with pytest.raises(ValueError):
        assess(evaluated_at=value)


@pytest.mark.parametrize("duration", (
    timedelta(0),
    timedelta(seconds=-1),
    timedelta(days=1, microseconds=1),
))
def test_invalid_validity_window(duration):
    _, observation, _ = fixture()

    with pytest.raises(ValueError):
        replace(
            observation,
            valid_until=observation.observed_at+duration,
        )


def test_expiry_boundary_is_exclusive():
    request, observation, reference = fixture()

    result = assess((
        request,
        replace(observation, valid_until=NOW),
        reference,
    ))

    assert result.state is AccessPolicyState.STALE
    assert "POLICY_VALIDITY_EXPIRED" in result.reason_codes
    denied(result)


def test_missing_policy_evidence():
    result = assess(observation=None)

    assert result.state is AccessPolicyState.INSUFFICIENT_EVIDENCE
    assert result.policy_id is None
    assert result.policy_revision is None
    denied(result)


def test_missing_policy_does_not_mask_request_conflict():
    request, _, reference = fixture()

    result = assess((
        replace(request, principal_id="different-principal"),
        None,
        reference,
    ))

    assert result.state is AccessPolicyState.CONFLICTING
    assert "POLICY_OBSERVATION_MISSING" in result.reason_codes
    denied(result)


@pytest.mark.parametrize("verification", tuple(Verification))
@pytest.mark.parametrize("revision", (1, 2, 3))
@pytest.mark.parametrize("conflict", (False, True))
def test_evidence_precedence(verification, revision, conflict):
    request, observation, reference = fixture()

    observation = replace(
        observation,
        verification_state=verification,
        policy_revision=revision,
        policy_id="different-policy" if conflict else "policy-one",
    )

    result = assess((request, observation, reference))

    if verification.value == "REJECTED":
        expected = AccessPolicyState.REJECTED
    elif verification.value == "CONFLICTING" or conflict or revision > 2:
        expected = AccessPolicyState.CONFLICTING
    elif verification.value == "STALE" or revision < 2:
        expected = AccessPolicyState.STALE
    elif verification.value != "VERIFIED":
        expected = AccessPolicyState.INSUFFICIENT_EVIDENCE
    else:
        expected = AccessPolicyState.CURRENT_REFERENCE

    assert result.state is expected
    assert len(result.reason_codes) == len(set(result.reason_codes))
    denied(result)


@pytest.mark.parametrize("verification", tuple(Verification))
def test_future_request_has_rejection_precedence(verification):
    request, observation, reference = fixture()

    result = assess((
        replace(
            request,
            requested_at=NOW+timedelta(seconds=1),
        ),
        replace(
            observation,
            verification_state=verification,
            policy_id="different-policy",
        ),
        reference,
    ))

    assert result.state is AccessPolicyState.REJECTED
    assert "REQUEST_FROM_FUTURE" in result.reason_codes
    assert "POLICY_ID_MISMATCH" in result.reason_codes
    denied(result)


@pytest.mark.parametrize("offset", (-12, -5, 0, 5, 14))
def test_timezone_normalization(offset):
    request, observation, reference = fixture()

    alternate = timezone(timedelta(hours=offset))

    result = assess((
        replace(
            request,
            requested_at=request.requested_at.astimezone(alternate),
        ),
        replace(
            observation,
            observed_at=observation.observed_at.astimezone(alternate),
            valid_until=observation.valid_until.astimezone(alternate),
        ),
        reference,
    ))

    assert result.reference_consistent
    denied(result)


@pytest.mark.parametrize("field", (
    "execution_authorized",
    "communication_authorized",
    "access_authorized",
    "principal_authenticated",
    "policy_authenticated",
    "live_policy_verified",
    "live_resource_ownership_verified",
    "firewall_modification_authorized",
    "automatic_recovery_authorized",
    "automatic_failover_authorized",
))
def test_assessment_authority_is_immutable(field):
    result = assess()

    with pytest.raises((AttributeError, TypeError)):
        setattr(result, field, True)

    assert getattr(result, field) is False


def test_request_policy_and_reference_are_immutable():
    request, observation, reference = fixture()

    for record in (request, observation, reference):
        with pytest.raises((AttributeError, TypeError)):
            record.execution_authorized = True

        assert record.execution_authorized is False


def test_current_reference_is_not_operational_permission():
    result = assess()

    assert ACCESS_POLICY_SCHEMA_VERSION == 1
    assert result.reference_consistent is True
    assert result.reason_codes == ("CURRENT_DENY_REFERENCE",)

    denied(result)
