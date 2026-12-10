"""Offline Layer 2 CADR segmentation continuity references.

No strategy activation, network mutation, live policy
verification, communication authorization or operational
rotation authority.
"""

from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from enum import StrEnum

from backend.app.core.component_manager import SecurityComponent

from backend.app.core.layer2_zones import (
    SECURITY_ZONES,
    DEFAULT_DENY_MATRIX,
    ReferenceDecision,
    ZoneName,
    ZoneRestriction,
    component_matches_zone,
    get_security_zone,
    reference_decision,
)

from backend.app.core.layer2_membership import (
    MembershipAssessmentState,
    assess_membership,
)

from backend.app.core.layer2_topology import (
    TopologyAssessmentState,
    assess_topology,
)

from backend.app.core.layer2_aslfr_continuity import (
    ZonePolicyReference,
    ZoneContinuityReference,
    default_deny_inventory,
)

from backend.app.core.layer2_aslfr_health import MAX_HEALTH_AGE

from backend.app.core.layer2_cadr_contracts import (
    Layer2RotationReference,
)

from backend.app.core.layer2_cadr_ownership import (
    RotationOwnershipState,
    assess_rotation_ownership,
)


CADR_CONTINUITY_VERSION = 1
MAX_REVISION = 2**63-1

CONTINUITY_ASSERTIONS = (
    "quarantine_isolation_reported",
    "formation_isolation_reported",
    "current_configuration_preserved",
    "target_segmentation_compatible",
    "rollback_segmentation_compatible",
    "transition_default_deny_preserved",
)


class RotationContinuityState(StrEnum):
    REVIEWABLE_REFERENCE = "REVIEWABLE_REFERENCE"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    STALE = "STALE"
    CONFLICTING = "CONFLICTING"
    REJECTED = "REJECTED"


class _ReferenceOnly:
    __slots__ = ()

    reference_decision = property(
        lambda self: ReferenceDecision.DENY
    )

    human_review_required = property(lambda self: True)
    execution_authorized = property(lambda self: False)
    rotation_authorized = property(lambda self: False)
    automatic_rotation_authorized = property(lambda self: False)
    communication_authorized = property(lambda self: False)
    strategy_mutation_authorized = property(lambda self: False)
    configuration_mutation_authorized = property(lambda self: False)
    component_mutation_authorized = property(lambda self: False)
    network_mutation_authorized = property(lambda self: False)
    firewall_modification_authorized = property(lambda self: False)
    routing_modification_authorized = property(lambda self: False)
    ownership_acquisition_authorized = property(lambda self: False)
    ownership_release_authorized = property(lambda self: False)
    rollback_execution_authorized = property(lambda self: False)
    durable_ownership_verified = property(lambda self: False)
    durable_revision_verified = property(lambda self: False)
    operational_evidence_authenticated = property(lambda self: False)
    operational_coordination_established = property(lambda self: False)
    operational_eligibility_established = property(lambda self: False)
    operational_continuity_established = property(lambda self: False)
    operational_rotation_completed = property(lambda self: False)
    live_configuration_verified = property(lambda self: False)
    live_segmentation_verified = property(lambda self: False)
    live_topology_verified = property(lambda self: False)
    live_policy_verified = property(lambda self: False)


def _identity(value):
    if (
        type(value) is not str
        or not 1 <= len(value) <= 256
        or any(not 33 <= ord(char) <= 126 for char in value)
    ):
        raise ValueError("Invalid reference identity")


def _digest(value):
    if (
        type(value) is not str
        or len(value) != 64
        or any(char not in "0123456789abcdef" for char in value)
    ):
        raise ValueError("Invalid SHA-256 reference")


def _utc(value):
    if (
        type(value) is not datetime
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError("Timezone-aware timestamp required")

    return value.astimezone(timezone.utc)


@dataclass(frozen=True, slots=True)
class RotationContinuityReference(_ReferenceOnly):
    rotation: Layer2RotationReference
    observer_id: str
    observed_at: datetime
    topology_revision: int
    policy_revision: int
    policy_sha256: str
    evidence_sha256: str
    current_configuration_sha256: str
    target_configuration_sha256: str
    rollback_configuration_sha256: str
    zone_bindings: tuple[ZoneContinuityReference, ...]
    policy_pairs: tuple[ZonePolicyReference, ...]
    quarantine_isolation_reported: bool | None
    formation_isolation_reported: bool | None
    current_configuration_preserved: bool | None
    target_segmentation_compatible: bool | None
    rollback_segmentation_compatible: bool | None
    transition_default_deny_preserved: bool | None

    def __post_init__(self):
        if type(self.rotation) is not Layer2RotationReference:
            raise TypeError("Invalid rotation reference")

        _identity(self.observer_id)

        for name in (
            "policy_sha256",
            "evidence_sha256",
            "current_configuration_sha256",
            "target_configuration_sha256",
            "rollback_configuration_sha256",
        ):
            _digest(getattr(self, name))

        for value in (
            self.topology_revision,
            self.policy_revision,
        ):
            if (
                type(value) is not int
                or not 1 <= value <= MAX_REVISION
            ):
                raise ValueError("Invalid revision")

        object.__setattr__(
            self, "observed_at", _utc(self.observed_at)
        )

        if (
            type(self.zone_bindings) is not tuple
            or len(self.zone_bindings) > len(SECURITY_ZONES)
        ):
            raise ValueError("Invalid zone inventory")

        zones = set()
        resources = set()

        for binding in self.zone_bindings:
            if type(binding) is not ZoneContinuityReference:
                raise TypeError("Invalid zone binding")

            member = binding.membership

            if member.zone_id in zones:
                raise ValueError("Duplicate zone binding")

            if member.resource_id in resources:
                raise ValueError("Duplicate resource identity")

            zones.add(member.zone_id)
            resources.add(member.resource_id)

        if (
            type(self.policy_pairs) is not tuple
            or len(self.policy_pairs) > len(DEFAULT_DENY_MATRIX)
        ):
            raise ValueError("Invalid policy inventory")

        pairs = set()

        for item in self.policy_pairs:
            if type(item) is not ZonePolicyReference:
                raise TypeError("Invalid policy reference")

            pair = (
                item.source_zone,
                item.destination_zone,
            )

            if pair in pairs:
                raise ValueError("Duplicate policy pair")

            pairs.add(pair)

        for name in CONTINUITY_ASSERTIONS:
            value = getattr(self, name)

            if value is not None and type(value) is not bool:
                raise TypeError("Invalid continuity assertion")

        object.__setattr__(
            self,
            "zone_bindings",
            tuple(sorted(
                self.zone_bindings,
                key=lambda item: item.membership.zone_id,
            )),
        )

        object.__setattr__(
            self,
            "policy_pairs",
            tuple(sorted(
                self.policy_pairs,
                key=lambda item: (
                    item.source_zone,
                    item.destination_zone,
                ),
            )),
        )


@dataclass(frozen=True, slots=True)
class RotationContinuityAssessment(_ReferenceOnly):
    state: RotationContinuityState
    reason_codes: tuple[str, ...]
    operation_id: str
    reference: Layer2RotationReference | None = None

    @property
    def reviewable(self):
        return (
            self.state is
                RotationContinuityState.REVIEWABLE_REFERENCE
            and self.reference is not None
        )


def assess_rotation_continuity(
    current,
    target,
    component,
    *,
    operation_id,
    reference,
    expected_revision,
    expected_target_configuration_sha256,
    component_health,
    expected_component_health,
    readiness,
    expected_readiness,
    timing,
    expected_timing,
    expected_readiness_observer,
    expected_timing_observer,
    ownership,
    expected_ownership,
    coordination,
    expected_coordination,
    expected_ownership_observer,
    expected_coordination_observer,
    continuity,
    expected_continuity,
    expected_continuity_observer,
    evaluated_at,
    maximum_age,
):
    """Recompute CADR ownership and segmentation references."""

    _identity(expected_continuity_observer)
    evaluated_at = _utc(evaluated_at)

    if (
        type(maximum_age) is not timedelta
        or not timedelta(0) < maximum_age <= MAX_HEALTH_AGE
    ):
        raise ValueError("Invalid evidence age")

    if type(component) is not SecurityComponent:
        raise TypeError("Invalid component snapshot")

    component = replace(component)

    prior = assess_rotation_ownership(
        current,
        target,
        component,
        operation_id=operation_id,
        reference=reference,
        expected_revision=expected_revision,
        expected_target_configuration_sha256=
            expected_target_configuration_sha256,
        component_health=component_health,
        expected_component_health=expected_component_health,
        readiness=readiness,
        expected_readiness=expected_readiness,
        timing=timing,
        expected_timing=expected_timing,
        expected_readiness_observer=expected_readiness_observer,
        expected_timing_observer=expected_timing_observer,
        ownership=ownership,
        expected_ownership=expected_ownership,
        coordination=coordination,
        expected_coordination=expected_coordination,
        expected_ownership_observer=expected_ownership_observer,
        expected_coordination_observer=expected_coordination_observer,
        evaluated_at=evaluated_at,
        maximum_age=maximum_age,
    )

    rejected = []
    conflicting = []
    stale = []
    insufficient = []

    buckets = {
        "REJECTED": rejected,
        "CONFLICTING": conflicting,
        "STALE": stale,
        "INSUFFICIENT_EVIDENCE": insufficient,
    }

    if prior.state is not RotationOwnershipState.REVIEWABLE_REFERENCE:
        buckets[prior.state.value].extend(
            "OWNERSHIP:"+reason
            for reason in prior.reason_codes
        )

    if expected_continuity_observer in {
        expected_readiness_observer,
        expected_timing_observer,
        expected_ownership_observer,
        expected_coordination_observer,
    }:
        rejected.append("CONTINUITY_OBSERVER_COLLISION")

    if type(expected_continuity) is not RotationContinuityReference:
        raise TypeError("Invalid expected continuity reference")

    if continuity is None:
        insufficient.append("CONTINUITY_REFERENCE_MISSING")

        references = (
            ("EXPECTED", expected_continuity),
        )

    else:
        if type(continuity) is not RotationContinuityReference:
            raise TypeError("Invalid supplied continuity reference")

        if continuity != expected_continuity:
            conflicting.append("CONTINUITY_REFERENCE_MISMATCH")

        references = (
            ("SUPPLIED", continuity),
            ("EXPECTED", expected_continuity),
        )

    expected_bindings = {
        item.membership.zone_id: item
        for item in expected_continuity.zone_bindings
    }

    for label, item in references:
        rotation = item.rotation

        if rotation != reference:
            if reference is not None:
                conflicting.append(label+"_ROTATION_MISMATCH")

        if (
            rotation.operation_id != operation_id
            or rotation.component.component_id != component.component_id
            or rotation.component.generation != component.component_generation
            or rotation.revision != expected_revision
        ):
            conflicting.append(label+"_ROTATION_IDENTITY_MISMATCH")

        if item.observer_id != expected_continuity_observer:
            conflicting.append(label+"_OBSERVER_MISMATCH")

        if item.observed_at > evaluated_at:
            rejected.append(label+"_FUTURE")

        elif evaluated_at-item.observed_at >= maximum_age:
            stale.append(label+"_STALE")

        for actual, expected, reason in (
            (
                item.current_configuration_sha256,
                expected_revision.configuration_sha256,
                "CURRENT_CONFIGURATION_MISMATCH",
            ),
            (
                item.target_configuration_sha256,
                expected_target_configuration_sha256,
                "TARGET_CONFIGURATION_MISMATCH",
            ),
            (
                item.rollback_configuration_sha256,
                expected_revision.configuration_sha256,
                "ROLLBACK_CONFIGURATION_MISMATCH",
            ),
            (
                item.rotation.target_configuration_sha256,
                expected_target_configuration_sha256,
                "ROTATION_CONFIGURATION_MISMATCH",
            ),
        ):
            if actual != expected:
                conflicting.append(label+"_"+reason)

        for name in CONTINUITY_ASSERTIONS:
            value = getattr(item, name)

            if value is False:
                rejected.append(label+"_"+name.upper()+"_FALSE")

            elif value is None:
                insufficient.append(
                    label+"_"+name.upper()+"_UNKNOWN"
                )

        zone_ids = {
            binding.membership.zone_id
            for binding in item.zone_bindings
        }

        for zone_id in sorted(set(SECURITY_ZONES)-zone_ids):
            insufficient.append(label+"_MISSING_ZONE:"+zone_id)

        pairs = {
            (entry.source_zone, entry.destination_zone)
            for entry in item.policy_pairs
        }

        if pairs != set(DEFAULT_DENY_MATRIX):
            insufficient.append(label+"_INCOMPLETE_DENY_MATRIX")

        for entry in item.policy_pairs:
            if (
                entry.decision is not ReferenceDecision.DENY
                or reference_decision(
                    entry.source_zone,
                    entry.destination_zone,
                ) is not ReferenceDecision.DENY
            ):
                rejected.append(label+"_DEFAULT_DENY_CHANGED")

        for binding in item.zone_bindings:
            member = binding.membership
            topology = binding.topology
            zone = get_security_zone(member.zone_id)
            prefix = label+":"+member.zone_id

            if not component_matches_zone(
                member.component_id, member.zone_id
            ):
                rejected.append(prefix+"_FORMATION_MISMATCH")

            if (
                zone.name is ZoneName.QUARANTINE
                and zone.restriction is not ZoneRestriction.ISOLATED
            ):
                rejected.append(prefix+"_QUARANTINE_CHANGED")

            if (
                zone.formation is rotation.component.formation
                and member.component_id != rotation.component.component_id
            ):
                rejected.append(prefix+"_ROTATION_BINDING_MISMATCH")

            if member.policy_revision != item.policy_revision:
                conflicting.append(prefix+"_POLICY_REVISION_MISMATCH")

            if topology.topology_revision != item.topology_revision:
                conflicting.append(prefix+"_TOPOLOGY_REVISION_MISMATCH")

            for stamp in (
                member.observed_at,
                topology.observed_at,
            ):
                if stamp > evaluated_at:
                    rejected.append(prefix+"_FUTURE_OBSERVATION")

                elif stamp > item.observed_at:
                    rejected.append(
                        prefix+"_OBSERVATION_POSTDATES_REFERENCE"
                    )

                elif evaluated_at-stamp >= maximum_age:
                    stale.append(prefix+"_STALE_OBSERVATION")

            expected = expected_bindings.get(member.zone_id)

            if expected is None:
                insufficient.append(
                    prefix+"_EXPECTED_BINDING_MISSING"
                )
                continue

            membership_result = assess_membership(
                member,
                expected_resource_id=
                    expected.membership.resource_id,
                expected_formation=
                    expected.membership.formation,
                expected_zone_id=
                    expected.membership.zone_id,
                expected_component_id=
                    expected.membership.component_id,
                expected_binding_reference=
                    expected.membership.binding_reference,
                expected_policy_revision=
                    expected_continuity.policy_revision,
                expected_generation=
                    expected.membership.membership_generation,
                evaluated_at=evaluated_at,
                maximum_age=maximum_age,
            )

            if (
                membership_result.state
                is not MembershipAssessmentState.CURRENT_REFERENCE
            ):
                buckets[membership_result.state.value].extend(
                    prefix+"_MEMBERSHIP:"+reason
                    for reason in membership_result.reason_codes
                )

            topology_result = assess_topology(
                topology,
                expected=expected.topology,
                membership=member,
                expected_membership_binding=
                    expected.membership.binding_reference,
                expected_membership_generation=
                    expected.membership.membership_generation,
                expected_policy_revision=
                    expected_continuity.policy_revision,
                evaluated_at=evaluated_at,
                maximum_age=maximum_age,
            )

            if (
                topology_result.state
                is not TopologyAssessmentState.CURRENT_REFERENCE
            ):
                buckets[topology_result.state.value].extend(
                    prefix+"_TOPOLOGY:"+reason
                    for reason in topology_result.reason_codes
                )

    if rejected:
        state = RotationContinuityState.REJECTED
    elif conflicting:
        state = RotationContinuityState.CONFLICTING
    elif stale:
        state = RotationContinuityState.STALE
    elif insufficient:
        state = RotationContinuityState.INSUFFICIENT_EVIDENCE
    else:
        return RotationContinuityAssessment(
            RotationContinuityState.REVIEWABLE_REFERENCE,
            ("ROTATION_CONTINUITY_REFERENCE_REVIEWABLE",),
            operation_id,
            reference,
        )

    return RotationContinuityAssessment(
        state,
        tuple(dict.fromkeys(
            rejected+conflicting+stale+insufficient
        )),
        operation_id,
    )
