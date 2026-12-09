"""Offline access binding against independent resource references.

Topology and membership are supplied evidence, not live observations
authenticated by this module. Every result retains default deny.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import StrEnum

from backend.app.core.layer2_zones import ReferenceDecision

from backend.app.core.layer2_membership import (
    ZoneMembership,
    MembershipAssessment,
    assess_membership,
)

from backend.app.core.layer2_topology import (
    TopologyObservation,
    TopologyAssessment,
    assess_topology,
)

from backend.app.core.layer2_access_policy import (
    AccessEndpoint,
    AccessRequest,
    AccessPolicyObservation,
    AccessPolicyReference,
)

from backend.app.core.layer2_access_rules import (
    AccessRule,
    AccessRuleReference,
    RuleEvaluation,
    RuleEvaluationState,
    evaluate_access_rules,
)


class AccessBindingState(StrEnum):
    CURRENT_REFERENCE = "CURRENT_REFERENCE"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    STALE = "STALE"
    CONFLICTING = "CONFLICTING"
    REJECTED = "REJECTED"


def _identity(value, field):
    if (
        type(value) is not str
        or not 1 <= len(value) <= 256
        or any(not 33 <= ord(c) <= 126 for c in value)
    ):
        raise ValueError(f"Invalid {field}")

    return value


def _revision(value, field):
    if (
        type(value) is not int
        or not 1 <= value <= 2**63-1
    ):
        raise ValueError(f"Invalid {field}")

    return value


def _endpoint_matches(endpoint, topology):
    return (
        topology.formation == endpoint.formation
        and topology.zone_id == endpoint.zone_id
        and topology.resource_id == endpoint.resource_id
        and topology.component_binding == endpoint.component_id
    )


@dataclass(frozen=True, slots=True)
class EndpointBindingReference:
    endpoint: AccessEndpoint
    expected_topology: TopologyObservation
    expected_membership_id: str
    expected_membership_binding: str
    expected_membership_generation: int
    expected_policy_revision: int
    expected_membership_evidence_reference: str
    execution_authorized: bool = False

    def __post_init__(self):
        if type(self.endpoint) is not AccessEndpoint:
            raise ValueError("Invalid expected endpoint")

        if type(self.expected_topology) is not TopologyObservation:
            raise ValueError("Invalid topology reference")

        if not _endpoint_matches(
            self.endpoint, self.expected_topology,
        ):
            raise ValueError("Topology reference binding mismatch")

        for field in (
            "expected_membership_id",
            "expected_membership_binding",
            "expected_membership_evidence_reference",
        ):
            _identity(getattr(self, field), field)

        for field in (
            "expected_membership_generation",
            "expected_policy_revision",
        ):
            _revision(getattr(self, field), field)

        if self.execution_authorized is not False:
            raise ValueError("Operational authority prohibited")


@dataclass(frozen=True, slots=True)
class EndpointBindingEvidence:
    topology: TopologyObservation | None
    membership: ZoneMembership | None
    execution_authorized: bool = False

    def __post_init__(self):
        if (
            self.topology is not None
            and type(self.topology) is not TopologyObservation
        ):
            raise ValueError("Invalid topology evidence")

        if (
            self.membership is not None
            and type(self.membership) is not ZoneMembership
        ):
            raise ValueError("Invalid membership evidence")

        if self.execution_authorized is not False:
            raise ValueError("Operational authority prohibited")


@dataclass(frozen=True, slots=True)
class AccessBindingReference:
    binding_id: str
    policy_reference: AccessPolicyReference
    source: EndpointBindingReference
    destination: EndpointBindingReference
    execution_authorized: bool = False

    def __post_init__(self):
        _identity(self.binding_id, "binding_id")

        if type(self.policy_reference) is not AccessPolicyReference:
            raise ValueError("Invalid policy reference")

        if (
            type(self.source) is not EndpointBindingReference
            or type(self.destination) is not EndpointBindingReference
        ):
            raise ValueError("Invalid endpoint binding references")

        if (
            self.source.endpoint !=
                self.policy_reference.expected_source
            or self.destination.endpoint !=
                self.policy_reference.expected_destination
        ):
            raise ValueError("Access reference endpoint mismatch")

        if any(
            endpoint.expected_policy_revision !=
                self.policy_reference.expected_policy_revision
            for endpoint in (self.source, self.destination)
        ):
            raise ValueError("Access reference policy revision mismatch")

        if self.execution_authorized is not False:
            raise ValueError("Operational authority prohibited")


@dataclass(frozen=True, slots=True)
class EndpointBindingAssessment:
    state: AccessBindingState
    reason_codes: tuple[str, ...]
    membership: MembershipAssessment | None = None
    topology: TopologyAssessment | None = None

    @property
    def execution_authorized(self):
        return False

    @property
    def communication_authorized(self):
        return False

    @property
    def live_resource_ownership_verified(self):
        return False


@dataclass(frozen=True, slots=True)
class AccessBindingAssessment:
    state: AccessBindingState
    reason_codes: tuple[str, ...]
    binding_id: str
    rules: RuleEvaluation
    source: EndpointBindingAssessment
    destination: EndpointBindingAssessment

    @property
    def reference_decision(self):
        return ReferenceDecision.DENY

    @property
    def reference_consistent(self):
        return self.state is AccessBindingState.CURRENT_REFERENCE

    @property
    def execution_authorized(self):
        return False

    @property
    def communication_authorized(self):
        return False

    @property
    def access_authorized(self):
        return False

    @property
    def principal_authenticated(self):
        return False

    @property
    def policy_authenticated(self):
        return False

    @property
    def live_policy_verified(self):
        return False

    @property
    def live_topology_verified(self):
        return False

    @property
    def live_resource_ownership_verified(self):
        return False

    @property
    def firewall_modification_authorized(self):
        return False

    @property
    def automatic_recovery_authorized(self):
        return False

    @property
    def automatic_failover_authorized(self):
        return False


PRECEDENCE = (
    AccessBindingState.REJECTED,
    AccessBindingState.CONFLICTING,
    AccessBindingState.STALE,
    AccessBindingState.INSUFFICIENT_EVIDENCE,
    AccessBindingState.CURRENT_REFERENCE,
)


def _groups():
    return {
        state: []
        for state in PRECEDENCE[:-1]
    }


def _add(groups, state, reason):
    if state in groups:
        groups[state].append(reason)


def _finish(groups, success_reason):
    state = next(
        (
            item for item in PRECEDENCE[:-1]
            if groups[item]
        ),
        AccessBindingState.CURRENT_REFERENCE,
    )

    reasons = tuple(
        dict.fromkeys(
            reason
            for item in PRECEDENCE[:-1]
            for reason in groups[item]
        )
    )

    return state, reasons or (success_reason,)


def _merge(groups, result, prefix):
    state = AccessBindingState(result.state.value)

    if state in groups:
        groups[state].extend(
            f"{prefix}:{reason}"
            for reason in result.reason_codes
        )


def _declared(groups, observation, prefix, evaluated, maximum_age):
    declared = observation.verification_state.value

    mapping = {
        "REJECTED": AccessBindingState.REJECTED,
        "CONFLICTING": AccessBindingState.CONFLICTING,
        "STALE": AccessBindingState.STALE,
        "UNKNOWN": AccessBindingState.INSUFFICIENT_EVIDENCE,
        "UNVERIFIED": AccessBindingState.INSUFFICIENT_EVIDENCE,
    }

    if declared != "VERIFIED":
        _add(
            groups,
            mapping.get(
                declared,
                AccessBindingState.INSUFFICIENT_EVIDENCE,
            ),
            f"{prefix}_DECLARED_{declared}",
        )

    if observation.observed_at > evaluated:
        _add(
            groups, AccessBindingState.REJECTED,
            f"{prefix}_FROM_FUTURE",
        )
    elif evaluated-observation.observed_at > maximum_age:
        _add(
            groups, AccessBindingState.STALE,
            f"{prefix}_EXPIRED",
        )


def _compare_revision(groups, actual, expected, prefix):
    if actual > expected:
        _add(
            groups, AccessBindingState.CONFLICTING,
            f"{prefix}_AHEAD",
        )
    elif actual < expected:
        _add(
            groups, AccessBindingState.STALE,
            f"{prefix}_BEHIND",
        )


def assess_endpoint_binding(
    endpoint: AccessEndpoint,
    *,
    evidence: EndpointBindingEvidence,
    reference: EndpointBindingReference,
    requested_at: datetime,
    evaluated_at: datetime,
    maximum_age: timedelta,
) -> EndpointBindingAssessment:
    """Independently assess both supplied resource evidence channels."""

    if type(endpoint) is not AccessEndpoint:
        raise TypeError("Invalid endpoint")

    if type(evidence) is not EndpointBindingEvidence:
        raise TypeError("Invalid endpoint binding evidence")

    if type(reference) is not EndpointBindingReference:
        raise TypeError("Invalid endpoint binding reference")

    for value in (requested_at, evaluated_at):
        if (
            not isinstance(value, datetime)
            or value.tzinfo is None
            or value.utcoffset() is None
        ):
            raise ValueError("Invalid assessment timestamp")

    requested = requested_at.astimezone(timezone.utc)
    evaluated = evaluated_at.astimezone(timezone.utc)

    if (
        type(maximum_age) is not timedelta
        or not timedelta(0) < maximum_age <= timedelta(days=1)
    ):
        raise ValueError("Invalid maximum_age")

    groups = _groups()

    if requested > evaluated:
        _add(
            groups, AccessBindingState.REJECTED,
            "REQUEST_FROM_FUTURE",
        )
    elif evaluated-requested > maximum_age:
        _add(
            groups, AccessBindingState.STALE,
            "REQUEST_EXPIRED",
        )

    if endpoint != reference.endpoint:
        _add(
            groups, AccessBindingState.CONFLICTING,
            "ENDPOINT_REFERENCE_MISMATCH",
        )

    membership = evidence.membership
    topology = evidence.topology

    membership_result = None
    topology_result = None

    if membership is None:
        _add(
            groups,
            AccessBindingState.INSUFFICIENT_EVIDENCE,
            "MEMBERSHIP_MISSING",
        )

    else:
        _declared(
            groups, membership, "MEMBERSHIP",
            evaluated, maximum_age,
        )

        membership_result = assess_membership(
            membership,
            expected_resource_id=reference.endpoint.resource_id,
            expected_formation=reference.endpoint.formation,
            expected_zone_id=reference.endpoint.zone_id,
            expected_component_id=reference.endpoint.component_id,
            expected_binding_reference=
                reference.expected_membership_binding,
            expected_policy_revision=
                reference.expected_policy_revision,
            expected_generation=
                reference.expected_membership_generation,
            evaluated_at=evaluated,
            maximum_age=maximum_age,
        )

        _merge(groups, membership_result, "MEMBERSHIP")

        if membership.membership_id != reference.expected_membership_id:
            _add(
                groups, AccessBindingState.CONFLICTING,
                "MEMBERSHIP_ID_MISMATCH",
            )

        if (
            membership.evidence_reference !=
            reference.expected_membership_evidence_reference
        ):
            _add(
                groups, AccessBindingState.CONFLICTING,
                "MEMBERSHIP_EVIDENCE_MISMATCH",
            )

        if membership.observed_at > requested:
            _add(
                groups,
                AccessBindingState.INSUFFICIENT_EVIDENCE,
                "MEMBERSHIP_POSTDATES_REQUEST",
            )

    if topology is None:
        _add(
            groups,
            AccessBindingState.INSUFFICIENT_EVIDENCE,
            "TOPOLOGY_MISSING",
        )

    else:
        _declared(
            groups, topology, "TOPOLOGY",
            evaluated, maximum_age,
        )

        expected = reference.expected_topology

        if not _endpoint_matches(reference.endpoint, topology):
            _add(
                groups, AccessBindingState.CONFLICTING,
                "TOPOLOGY_ENDPOINT_MISMATCH",
            )

        _compare_revision(
            groups,
            topology.topology_revision,
            expected.topology_revision,
            "TOPOLOGY_REVISION",
        )

        # Inspect identity and reference fields independently.
        # Missing membership must not mask contradictory topology.
        for field in (
            "topology_id",
            "formation",
            "zone_id",
            "resource_id",
            "resource_type",
            "component_binding",
            "namespace_reference",
            "interface_reference",
            "network_address_reference",
            "policy_reference",
            "ownership_reference",
            "observation_reference",
        ):
            if getattr(topology, field) != getattr(expected, field):
                _add(
                    groups, AccessBindingState.CONFLICTING,
                    f"TOPOLOGY_REFERENCE_MISMATCH:{field}",
                )

        if topology.observed_at > requested:
            _add(
                groups,
                AccessBindingState.INSUFFICIENT_EVIDENCE,
                "TOPOLOGY_POSTDATES_REQUEST",
            )

        if membership is not None:
            topology_result = assess_topology(
                topology,
                expected=expected,
                membership=membership,
                expected_membership_binding=
                    reference.expected_membership_binding,
                expected_membership_generation=
                    reference.expected_membership_generation,
                expected_policy_revision=
                    reference.expected_policy_revision,
                evaluated_at=evaluated,
                maximum_age=maximum_age,
            )

            _merge(groups, topology_result, "TOPOLOGY")

    state, reasons = _finish(
        groups, "CURRENT_ENDPOINT_REFERENCE",
    )

    return EndpointBindingAssessment(
        state=state,
        reason_codes=reasons,
        membership=membership_result,
        topology=topology_result,
    )


def assess_access_binding(
    request: AccessRequest,
    *,
    observation: AccessPolicyObservation | None,
    rules: tuple[AccessRule, ...],
    rule_references: tuple[AccessRuleReference, ...],
    source_evidence: EndpointBindingEvidence,
    destination_evidence: EndpointBindingEvidence,
    reference: AccessBindingReference,
    evaluated_at: datetime,
    maximum_age: timedelta,
) -> AccessBindingAssessment:
    """Combine deny-rule evaluation with independent endpoint evidence."""

    if type(reference) is not AccessBindingReference:
        raise TypeError("Invalid access binding reference")

    rule_result = evaluate_access_rules(
        request,
        observation=observation,
        policy_reference=reference.policy_reference,
        rules=rules,
        references=rule_references,
        evaluated_at=evaluated_at,
        maximum_age=maximum_age,
    )

    source = assess_endpoint_binding(
        request.source,
        evidence=source_evidence,
        reference=reference.source,
        requested_at=request.requested_at,
        evaluated_at=evaluated_at,
        maximum_age=maximum_age,
    )

    destination = assess_endpoint_binding(
        request.destination,
        evidence=destination_evidence,
        reference=reference.destination,
        requested_at=request.requested_at,
        evaluated_at=evaluated_at,
        maximum_age=maximum_age,
    )

    groups = _groups()

    if rule_result.state not in {
        RuleEvaluationState.EXPLICIT_DENY,
        RuleEvaluationState.DEFAULT_DENY,
    }:
        _merge(groups, rule_result, "RULES")

    _merge(groups, source, "SOURCE")
    _merge(groups, destination, "DESTINATION")

    # A resource identity cannot identify two contradictory
    # endpoint bindings in the same access assessment.
    if (
        request.source.resource_id == request.destination.resource_id
        and request.source != request.destination
    ):
        _add(
            groups, AccessBindingState.CONFLICTING,
            "RESOURCE_ID_ENDPOINT_CONFLICT",
        )

    # When both endpoints identify the same resource, require
    # the independently supplied references to agree.
    if (
        request.source == request.destination
        and reference.source != reference.destination
    ):
        _add(
            groups, AccessBindingState.CONFLICTING,
            "SAME_RESOURCE_REFERENCE_CONFLICT",
        )

    state, reasons = _finish(
        groups, "CURRENT_DENY_BINDING_REFERENCE",
    )

    return AccessBindingAssessment(
        state=state,
        reason_codes=reasons,
        binding_id=reference.binding_id,
        rules=rule_result,
        source=source,
        destination=destination,
    )
