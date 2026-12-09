"""Permanent offline access-resource binding regression."""

from dataclasses import replace
from datetime import timedelta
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

from backend.app.core.layer2_access_rules import (
    RuleEvaluationState,
)

from backend.app.core.layer2_access_binding import (
    AccessBindingState as State,
    AccessBindingReference,
    EndpointBindingReference,
    EndpointBindingEvidence,
    assess_endpoint_binding,
    assess_access_binding,
)

from test_layer2_access_policy import (
    NOW, AGE, EARLIER, endpoint, fixture,
)

from test_layer2_access_rules import make_rule

from test_layer2_telemetry_correlation import (
    fixture as resource_fixture,
)


def resource_evidence(value):
    role = value.component_id.rsplit("-", 1)[-1]
    zone = int(value.zone_id.rsplit("Z", 1)[-1])

    _, topology, membership, _ = resource_fixture(
        formation=value.formation,
        role=role,
        zone=zone,
    )

    topology = replace(
        topology,
        resource_id=value.resource_id,
        observed_at=EARLIER,
    )

    membership = replace(
        membership,
        resource_id=value.resource_id,
        observed_at=EARLIER,
    )

    reference = EndpointBindingReference(
        endpoint=value,
        expected_topology=topology,
        expected_membership_id=membership.membership_id,
        expected_membership_binding=membership.binding_reference,
        expected_membership_generation=membership.membership_generation,
        expected_policy_revision=membership.policy_revision,
        expected_membership_evidence_reference=
            membership.evidence_reference,
    )

    evidence = EndpointBindingEvidence(
        topology=topology,
        membership=membership,
    )

    return evidence, reference


def bundle(source=None, destination=None, action=AccessAction.CONNECT):
    policy = fixture(
        source=source,
        destination=destination,
        action=action,
    )

    request, observation, policy_reference = policy

    source_evidence, source_reference = resource_evidence(
        request.source,
    )

    destination_evidence, destination_reference = resource_evidence(
        request.destination,
    )

    rule, rule_reference = make_rule(policy)

    reference = AccessBindingReference(
        binding_id="binding-one",
        policy_reference=policy_reference,
        source=source_reference,
        destination=destination_reference,
    )

    return request, {
        "observation": observation,
        "rules": (rule,),
        "rule_references": (rule_reference,),
        "source_evidence": source_evidence,
        "destination_evidence": destination_evidence,
        "reference": reference,
        "evaluated_at": NOW,
        "maximum_age": AGE,
    }


def assess(value=None, **changes):
    request, arguments = value or bundle()

    return assess_access_binding(
        request,
        **{**arguments, **changes},
    )


def denied(result):
    assert result.reference_decision is ReferenceDecision.DENY

    for field in (
        "execution_authorized",
        "communication_authorized",
        "access_authorized",
        "principal_authenticated",
        "policy_authenticated",
        "live_policy_verified",
        "live_topology_verified",
        "live_resource_ownership_verified",
        "firewall_modification_authorized",
        "automatic_recovery_authorized",
        "automatic_failover_authorized",
    ):
        assert getattr(result, field) is False

    for item in (result.source, result.destination):
        assert item.execution_authorized is False
        assert item.communication_authorized is False
        assert item.live_resource_ownership_verified is False


ZONE_BINDINGS = tuple(product(Formation, range(1, 7)))


@pytest.mark.parametrize("source", ZONE_BINDINGS)
@pytest.mark.parametrize("destination", ZONE_BINDINGS)
@pytest.mark.parametrize("action", tuple(AccessAction))
def test_complete_formation_zone_binding(
    source, destination, action,
):
    value = bundle(
        source=endpoint(source[0], "ACTIVE", source[1]),
        destination=endpoint(
            destination[0], "STANDBY", destination[1],
        ),
        action=action,
    )

    result = assess(value)

    assert result.state is State.CURRENT_REFERENCE
    assert result.source.state is State.CURRENT_REFERENCE
    assert result.destination.state is State.CURRENT_REFERENCE
    assert result.rules.state is RuleEvaluationState.EXPLICIT_DENY

    assert result.source.membership is not None
    assert result.source.topology is not None
    assert result.destination.membership is not None
    assert result.destination.topology is not None

    denied(result)


@pytest.mark.parametrize("formation", tuple(Formation))
@pytest.mark.parametrize("role", ("ACTIVE", "STANDBY"))
@pytest.mark.parametrize("zone", range(1, 7))
def test_existing_endpoint_contract_integration(
    formation, role, zone,
):
    value = endpoint(formation, role, zone)

    evidence, reference = resource_evidence(value)

    result = assess_endpoint_binding(
        value,
        evidence=evidence,
        reference=reference,
        requested_at=NOW,
        evaluated_at=NOW,
        maximum_age=AGE,
    )

    assert result.state is State.CURRENT_REFERENCE
    assert result.execution_authorized is False


@pytest.mark.parametrize("side", (
    "source_evidence", "destination_evidence",
))
@pytest.mark.parametrize("missing", (
    "membership", "topology", "both",
))
def test_missing_resource_evidence(side, missing):
    request, arguments = bundle()

    original = arguments[side]

    evidence = replace(
        original,
        membership=(
            None
            if missing in {"membership", "both"}
            else original.membership
        ),
        topology=(
            None
            if missing in {"topology", "both"}
            else original.topology
        ),
    )

    result = assess(
        (request, arguments),
        **{side: evidence},
    )

    assert result.state is State.INSUFFICIENT_EVIDENCE

    denied(result)


@pytest.mark.parametrize("side", (
    "source_evidence", "destination_evidence",
))
@pytest.mark.parametrize("topology_state", tuple(Verification))
@pytest.mark.parametrize("membership_state", tuple(Verification))
def test_independent_resource_evidence_precedence(
    side, topology_state, membership_state,
):
    request, arguments = bundle()
    original = arguments[side]

    changed = replace(
        original,
        topology=replace(
            original.topology,
            verification_state=topology_state,
        ),
        membership=replace(
            original.membership,
            verification_state=membership_state,
        ),
    )

    result = assess(
        (request, arguments),
        **{side: changed},
    )

    declared = (topology_state, membership_state)

    if Verification.REJECTED in declared:
        expected = State.REJECTED
    elif Verification.CONFLICTING in declared:
        expected = State.CONFLICTING
    elif Verification.STALE in declared:
        expected = State.STALE
    elif any(
        item is not Verification.VERIFIED
        for item in declared
    ):
        expected = State.INSUFFICIENT_EVIDENCE
    else:
        expected = State.CURRENT_REFERENCE

    assert result.state is expected

    denied(result)


@pytest.mark.parametrize("source_state", tuple(Verification))
@pytest.mark.parametrize("destination_state", tuple(Verification))
def test_both_endpoints_are_assessed_independently(
    source_state, destination_state,
):
    request, arguments = bundle()

    changes = {}

    for side, state in (
        ("source_evidence", source_state),
        ("destination_evidence", destination_state),
    ):
        evidence = arguments[side]

        changes[side] = replace(
            evidence,
            membership=replace(
                evidence.membership,
                verification_state=state,
            ),
        )

    result = assess(
        (request, arguments),
        **changes,
    )

    declared = (source_state, destination_state)

    if Verification.REJECTED in declared:
        expected = State.REJECTED
    elif Verification.CONFLICTING in declared:
        expected = State.CONFLICTING
    elif Verification.STALE in declared:
        expected = State.STALE
    elif any(
        item is not Verification.VERIFIED
        for item in declared
    ):
        expected = State.INSUFFICIENT_EVIDENCE
    else:
        expected = State.CURRENT_REFERENCE

    assert result.state is expected

    denied(result)


@pytest.mark.parametrize("side", (
    "source_evidence", "destination_evidence",
))
@pytest.mark.parametrize("missing,remaining", (
    ("topology", "membership"),
    ("membership", "topology"),
))
def test_missing_evidence_does_not_mask_rejection(
    side, missing, remaining,
):
    request, arguments = bundle()

    original = arguments[side]

    evidence = replace(
        original,
        **{
            missing: None,
            remaining: replace(
                getattr(original, remaining),
                verification_state=Verification.REJECTED,
            ),
        },
    )

    result = assess(
        (request, arguments),
        **{side: evidence},
    )

    assert result.state is State.REJECTED

    denied(result)


@pytest.mark.parametrize("side", (
    "source_evidence", "destination_evidence",
))
@pytest.mark.parametrize("field", (
    "topology_id",
    "resource_id",
    "namespace_reference",
    "interface_reference",
    "network_address_reference",
    "policy_reference",
    "ownership_reference",
    "observation_reference",
))
def test_topology_conflict_without_membership(side, field):
    request, arguments = bundle()

    original = arguments[side]

    evidence = replace(
        original,
        membership=None,
        topology=replace(
            original.topology,
            **{field: "contradictory-reference"},
        ),
    )

    result = assess(
        (request, arguments),
        **{side: evidence},
    )

    assert result.state is State.CONFLICTING

    denied(result)


@pytest.mark.parametrize("side", (
    "source_evidence", "destination_evidence",
))
@pytest.mark.parametrize("field", (
    "membership_id",
    "resource_id",
    "binding_reference",
    "evidence_reference",
))
def test_membership_conflict_without_topology(side, field):
    request, arguments = bundle()

    original = arguments[side]

    evidence = replace(
        original,
        topology=None,
        membership=replace(
            original.membership,
            **{field: "contradictory-reference"},
        ),
    )

    result = assess(
        (request, arguments),
        **{side: evidence},
    )

    assert result.state is State.CONFLICTING

    denied(result)


@pytest.mark.parametrize("side", (
    "source_evidence", "destination_evidence",
))
@pytest.mark.parametrize("revision,expected", (
    (1, State.STALE),
    (2, State.CURRENT_REFERENCE),
    (3, State.CONFLICTING),
))
def test_topology_revision_independent_assessment(
    side, revision, expected,
):
    request, arguments = bundle()

    original = arguments[side]

    evidence = replace(
        original,
        topology=replace(
            original.topology,
            topology_revision=revision,
        ),
    )

    result = assess(
        (request, arguments),
        **{side: evidence},
    )

    assert result.state is expected

    denied(result)


@pytest.mark.parametrize("side", (
    "source_evidence", "destination_evidence",
))
@pytest.mark.parametrize("field", (
    "membership_generation", "policy_revision",
))
@pytest.mark.parametrize("revision,expected", (
    (1, State.STALE),
    (2, State.CURRENT_REFERENCE),
    (3, State.CONFLICTING),
))
def test_membership_revision_assessment(
    side, field, revision, expected,
):
    request, arguments = bundle()
    original = arguments[side]

    evidence = replace(
        original,
        membership=replace(
            original.membership,
            **{field: revision},
        ),
    )

    result = assess(
        (request, arguments),
        **{side: evidence},
    )

    assert result.state is expected

    denied(result)


@pytest.mark.parametrize("side", (
    "source_evidence", "destination_evidence",
))
@pytest.mark.parametrize("channel", ("topology", "membership"))
@pytest.mark.parametrize("seconds,expected", (
    (-61, State.STALE),
    (1, State.REJECTED),
))
def test_resource_evidence_chronology(
    side, channel, seconds, expected,
):
    request, arguments = bundle()
    original = arguments[side]

    evidence = replace(
        original,
        **{
            channel: replace(
                getattr(original, channel),
                observed_at=NOW+timedelta(seconds=seconds),
            ),
        },
    )

    result = assess(
        (request, arguments),
        **{side: evidence},
    )

    assert result.state is expected

    denied(result)


@pytest.mark.parametrize("side", (
    "source_evidence", "destination_evidence",
))
@pytest.mark.parametrize("channel", ("topology", "membership"))
def test_resource_evidence_postdates_request(side, channel):
    request, arguments = bundle()

    request = replace(
        request,
        requested_at=EARLIER,
    )

    original = arguments[side]

    evidence = replace(
        original,
        **{
            channel: replace(
                getattr(original, channel),
                observed_at=NOW,
            ),
        },
    )

    result = assess(
        (request, arguments),
        **{side: evidence},
    )

    assert result.state is State.INSUFFICIENT_EVIDENCE

    denied(result)


@pytest.mark.parametrize("policy_state", tuple(Verification))
@pytest.mark.parametrize("resource_state", tuple(Verification))
def test_policy_and_binding_precedence(
    policy_state, resource_state,
):
    request, arguments = bundle()

    evidence = arguments["source_evidence"]

    result = assess(
        (request, arguments),
        observation=replace(
            arguments["observation"],
            verification_state=policy_state,
        ),
        source_evidence=replace(
            evidence,
            membership=replace(
                evidence.membership,
                verification_state=resource_state,
            ),
        ),
    )

    states = (policy_state, resource_state)

    if Verification.REJECTED in states:
        expected = State.REJECTED
    elif Verification.CONFLICTING in states:
        expected = State.CONFLICTING
    elif Verification.STALE in states:
        expected = State.STALE
    elif any(item is not Verification.VERIFIED for item in states):
        expected = State.INSUFFICIENT_EVIDENCE
    else:
        expected = State.CURRENT_REFERENCE

    assert result.state is expected

    denied(result)


def test_empty_rules_retain_default_deny():
    result = assess(
        rules=(),
        rule_references=(),
    )

    assert result.state is State.CURRENT_REFERENCE
    assert result.rules.state is RuleEvaluationState.DEFAULT_DENY

    denied(result)


def test_duplicate_rules_prevent_current_binding():
    request, arguments = bundle()

    result = assess(
        (request, arguments),
        rules=arguments["rules"]*2,
    )

    assert result.state is State.CONFLICTING

    denied(result)


def test_missing_policy_does_not_mask_resource_rejection():
    request, arguments = bundle()
    original = arguments["destination_evidence"]

    result = assess(
        (request, arguments),
        observation=None,
        destination_evidence=replace(
            original,
            membership=replace(
                original.membership,
                verification_state=Verification.REJECTED,
            ),
        ),
    )

    assert result.state is State.REJECTED

    denied(result)


def test_same_resource_identical_endpoint_reference():
    value = endpoint()

    result = assess(
        bundle(source=value, destination=value),
    )

    assert result.state is State.CURRENT_REFERENCE

    denied(result)


def test_same_resource_contradictory_endpoint_binding():
    source = endpoint()

    destination = replace(
        endpoint(Formation.SECONDARY, "ACTIVE", 2),
        resource_id=source.resource_id,
    )

    result = assess(
        bundle(source=source, destination=destination),
    )

    assert result.state is State.CONFLICTING
    assert "RESOURCE_ID_ENDPOINT_CONFLICT" in result.reason_codes

    denied(result)


def test_same_resource_conflicting_independent_reference():
    value = endpoint()

    request, arguments = bundle(
        source=value,
        destination=value,
    )

    reference = arguments["reference"]

    changed = replace(
        reference.destination,
        expected_membership_id="other-membership",
    )

    evidence = replace(
        arguments["destination_evidence"],
        membership=replace(
            arguments["destination_evidence"].membership,
            membership_id="other-membership",
        ),
    )

    result = assess(
        (request, arguments),
        reference=replace(reference, destination=changed),
        destination_evidence=evidence,
    )

    assert result.state is State.CONFLICTING
    assert "SAME_RESOURCE_REFERENCE_CONFLICT" in result.reason_codes

    denied(result)


@pytest.mark.parametrize("value", (
    True, 1, 0, None, "False",
))
def test_authority_injection_rejected(value):
    _, arguments = bundle()

    for record in (
        arguments["reference"],
        arguments["reference"].source,
        arguments["source_evidence"],
    ):
        with pytest.raises(ValueError):
            replace(record, execution_authorized=value)


@pytest.mark.parametrize("value", (
    "", " ", "invalid reference", "x"*257,
    "\x00", None, True, 1,
))
@pytest.mark.parametrize("field", (
    "expected_membership_id",
    "expected_membership_binding",
    "expected_membership_evidence_reference",
))
def test_invalid_membership_reference_fields(field, value):
    _, arguments = bundle()
    reference = arguments["reference"].source

    with pytest.raises(ValueError):
        replace(reference, **{field: value})


@pytest.mark.parametrize("value", (
    0, -1, True, False, None, "2", 2**63,
))
@pytest.mark.parametrize("field", (
    "expected_policy_revision",
    "expected_membership_generation",
))
def test_invalid_reference_revisions(field, value):
    _, arguments = bundle()

    with pytest.raises(ValueError):
        replace(
            arguments["reference"].source,
            **{field: value},
        )


def test_contradictory_expected_endpoint_rejected():
    _, arguments = bundle()
    reference = arguments["reference"].source

    with pytest.raises(ValueError):
        replace(
            reference,
            endpoint=endpoint(zone=4),
        )


def test_reference_policy_revision_binding():
    _, arguments = bundle()
    reference = arguments["reference"]

    with pytest.raises(ValueError):
        replace(
            reference,
            source=replace(
                reference.source,
                expected_policy_revision=3,
            ),
        )


@pytest.mark.parametrize("field", (
    "execution_authorized",
    "communication_authorized",
    "access_authorized",
    "principal_authenticated",
    "policy_authenticated",
    "live_policy_verified",
    "live_topology_verified",
    "live_resource_ownership_verified",
    "firewall_modification_authorized",
    "automatic_recovery_authorized",
    "automatic_failover_authorized",
))
def test_result_authority_is_immutable(field):
    result = assess()

    with pytest.raises((AttributeError, TypeError)):
        setattr(result, field, True)

    assert getattr(result, field) is False


def test_access_binding_is_not_operational_enforcement():
    result = assess()

    assert result.state is State.CURRENT_REFERENCE
    assert result.reference_consistent is True
    assert result.reason_codes == (
        "CURRENT_DENY_BINDING_REFERENCE",
    )

    denied(result)
