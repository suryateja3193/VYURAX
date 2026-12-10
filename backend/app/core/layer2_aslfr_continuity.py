"""Offline Layer 2 ASLFR segmentation continuity references.

No network changes, firewall execution, live topology
verification, durable recovery or communication authorization.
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
    ZoneMembership,
    MembershipAssessmentState,
    assess_membership,
)

from backend.app.core.layer2_topology import (
    TopologyObservation,
    TopologyAssessmentState,
    assess_topology,
)

from backend.app.core.layer2_aslfr_contracts import (
    RecoveryPairReference,
)

from backend.app.core.layer2_aslfr_ownership import (
    OwnershipState,
    assess_replacement_ownership,
)

from backend.app.core.layer2_aslfr_health import (
    MAX_HEALTH_AGE,
)


CONTINUITY_SCHEMA_VERSION = 1
MAX_REVISION = 2**63 - 1


class ContinuityState(StrEnum):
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
    recovery_authorized = property(lambda self: False)
    automatic_recovery_authorized = property(lambda self: False)
    automatic_failover_authorized = property(lambda self: False)
    communication_authorized = property(lambda self: False)
    network_mutation_authorized = property(lambda self: False)
    firewall_modification_authorized = property(lambda self: False)
    routing_modification_authorized = property(lambda self: False)
    component_mutation_authorized = property(lambda self: False)
    standby_promotion_authorized = property(lambda self: False)
    durable_ownership_verified = property(lambda self: False)
    operational_fencing_verified = property(lambda self: False)
    operational_evidence_authenticated = property(lambda self: False)
    live_segmentation_verified = property(lambda self: False)
    live_topology_verified = property(lambda self: False)
    operational_continuity_established = property(lambda self: False)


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


def _revision(value):
    if type(value) is not int or not 1 <= value <= MAX_REVISION:
        raise ValueError("Invalid reference revision")


@dataclass(frozen=True, slots=True)
class ZonePolicyReference(_ReferenceOnly):
    source_zone: str
    destination_zone: str
    decision: ReferenceDecision = ReferenceDecision.DENY

    def __post_init__(self):
        get_security_zone(self.source_zone)
        get_security_zone(self.destination_zone)

        if self.decision is not ReferenceDecision.DENY:
            raise ValueError("Non-deny reference prohibited")


def default_deny_inventory():
    return tuple(
        ZonePolicyReference(source, destination)
        for source, destination in sorted(DEFAULT_DENY_MATRIX)
    )


@dataclass(frozen=True, slots=True)
class ZoneContinuityReference(_ReferenceOnly):
    membership: ZoneMembership
    topology: TopologyObservation

    def __post_init__(self):
        if type(self.membership) is not ZoneMembership:
            raise TypeError("Invalid membership reference")

        if type(self.topology) is not TopologyObservation:
            raise TypeError("Invalid topology reference")

        if (
            self.membership.resource_id != self.topology.resource_id
            or self.membership.formation != self.topology.formation
            or self.membership.zone_id != self.topology.zone_id
            or self.membership.component_id !=
                self.topology.component_binding
        ):
            raise ValueError("Inconsistent zone resource binding")


@dataclass(frozen=True, slots=True)
class SegmentationContinuityReference(_ReferenceOnly):
    operation_id: str
    pair: RecoveryPairReference
    observer_id: str
    observed_at: datetime
    topology_revision: int
    policy_revision: int
    policy_sha256: str
    evidence_sha256: str
    zone_bindings: tuple[ZoneContinuityReference, ...]
    policy_pairs: tuple[ZonePolicyReference, ...]
    quarantine_isolation_reported: bool | None
    formation_isolation_reported: bool | None

    def __post_init__(self):
        _identity(self.operation_id)
        _identity(self.observer_id)
        _digest(self.policy_sha256)
        _digest(self.evidence_sha256)

        _revision(self.topology_revision)
        _revision(self.policy_revision)

        if type(self.pair) is not RecoveryPairReference:
            raise TypeError("Invalid recovery pair")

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

            membership = binding.membership

            if membership.zone_id in zones:
                raise ValueError("Duplicate zone binding")

            if membership.resource_id in resources:
                raise ValueError("Duplicate resource identity")

            zones.add(membership.zone_id)
            resources.add(membership.resource_id)

        if (
            type(self.policy_pairs) is not tuple
            or len(self.policy_pairs) > len(DEFAULT_DENY_MATRIX)
        ):
            raise ValueError("Invalid policy inventory")

        pairs = set()

        for item in self.policy_pairs:
            if type(item) is not ZonePolicyReference:
                raise TypeError("Invalid zone policy reference")

            pair = (item.source_zone, item.destination_zone)

            if pair in pairs:
                raise ValueError("Duplicate policy pair")

            pairs.add(pair)

        for field in (
            "quarantine_isolation_reported",
            "formation_isolation_reported",
        ):
            value = getattr(self, field)

            if value is not None and type(value) is not bool:
                raise TypeError("Invalid isolation assertion")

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
class ContinuityAssessment(_ReferenceOnly):
    state: ContinuityState
    reason_codes: tuple[str, ...]
    operation_id: str
    pair: RecoveryPairReference | None = None

    @property
    def reviewable(self):
        return (
            self.state is ContinuityState.REVIEWABLE_REFERENCE
            and self.pair is not None
        )


def assess_recovery_continuity(
    active,
    standby,
    *,
    operation_id,
    pair_reference,
    active_health,
    standby_health,
    expected_active_health,
    expected_standby_health,
    ownership,
    expected_ownership,
    fencing,
    expected_fencing,
    expected_ownership_observer,
    expected_fencing_observer,
    continuity,
    expected_continuity,
    expected_continuity_observer,
    evaluated_at,
    maximum_age,
):
    """Recompute recovery references and evaluate segmentation."""

    _identity(expected_continuity_observer)
    evaluated_at = _utc(evaluated_at)

    if (
        type(maximum_age) is not timedelta
        or not timedelta(0) < maximum_age <= MAX_HEALTH_AGE
    ):
        raise ValueError("Invalid evidence age")

    if (
        type(active) is not SecurityComponent
        or type(standby) is not SecurityComponent
    ):
        raise TypeError("Invalid recovery components")

    active = replace(active)
    standby = replace(standby)

    recovery = assess_replacement_ownership(
        active,
        standby,
        operation_id=operation_id,
        pair_reference=pair_reference,
        active_health=active_health,
        standby_health=standby_health,
        expected_active_health=expected_active_health,
        expected_standby_health=expected_standby_health,
        ownership=ownership,
        expected_ownership=expected_ownership,
        fencing=fencing,
        expected_fencing=expected_fencing,
        expected_ownership_observer=expected_ownership_observer,
        expected_fencing_observer=expected_fencing_observer,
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

    if recovery.state is not OwnershipState.REVIEWABLE_REFERENCE:
        buckets[recovery.state.value].extend(
            "RECOVERY:"+reason
            for reason in recovery.reason_codes
        )

    if expected_continuity_observer in {
        expected_ownership_observer,
        expected_fencing_observer,
    }:
        rejected.append("CONTINUITY_OBSERVER_COLLISION")

    if type(expected_continuity) is not SegmentationContinuityReference:
        raise TypeError("Invalid expected continuity reference")

    if continuity is None:
        insufficient.append("CONTINUITY_REFERENCE_MISSING")
        references = (("EXPECTED", expected_continuity),)

    else:
        if type(continuity) is not SegmentationContinuityReference:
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

    for label, current in references:
        if current.operation_id != operation_id:
            conflicting.append(label+"_OPERATION_MISMATCH")

        if current.pair != pair_reference:
            conflicting.append(label+"_RECOVERY_PAIR_MISMATCH")

        if current.observer_id != expected_continuity_observer:
            conflicting.append(label+"_OBSERVER_MISMATCH")

        if current.observed_at > evaluated_at:
            rejected.append(label+"_FUTURE")

        elif evaluated_at-current.observed_at >= maximum_age:
            stale.append(label+"_STALE")

        for field in (
            "quarantine_isolation_reported",
            "formation_isolation_reported",
        ):
            value = getattr(current, field)

            if value is False:
                rejected.append(label+"_"+field.upper()+"_FALSE")
            elif value is None:
                insufficient.append(label+"_"+field.upper()+"_UNKNOWN")

        zone_ids = {
            item.membership.zone_id
            for item in current.zone_bindings
        }

        for zone_id in sorted(set(SECURITY_ZONES)-zone_ids):
            insufficient.append(label+"_MISSING_ZONE:"+zone_id)

        pairs = {
            (item.source_zone, item.destination_zone)
            for item in current.policy_pairs
        }

        if pairs != set(DEFAULT_DENY_MATRIX):
            insufficient.append(label+"_INCOMPLETE_DENY_MATRIX")

        for item in current.policy_pairs:
            if (
                item.decision is not ReferenceDecision.DENY
                or reference_decision(
                    item.source_zone,
                    item.destination_zone,
                ) is not ReferenceDecision.DENY
            ):
                rejected.append(label+"_DEFAULT_DENY_CHANGED")

        for binding in current.zone_bindings:
            member = binding.membership
            topology = binding.topology

            zone = get_security_zone(member.zone_id)
            prefix = label+":"+member.zone_id

            if not component_matches_zone(
                member.component_id, member.zone_id
            ):
                rejected.append(prefix+"_FORMATION_MISMATCH")

            if zone.name is ZoneName.QUARANTINE:
                if zone.restriction is not ZoneRestriction.ISOLATED:
                    rejected.append(prefix+"_QUARANTINE_CHANGED")

            if (
                zone.formation is pair_reference.active.formation
                and member.component_id not in {
                    pair_reference.active.component_id,
                    pair_reference.standby.component_id,
                }
            ):
                rejected.append(prefix+"_RECOVERY_BINDING_MISMATCH")

            if member.policy_revision != current.policy_revision:
                conflicting.append(prefix+"_POLICY_REVISION_MISMATCH")

            if topology.topology_revision != current.topology_revision:
                conflicting.append(prefix+"_TOPOLOGY_REVISION_MISMATCH")

            for stamp in (member.observed_at, topology.observed_at):
                if stamp > evaluated_at:
                    rejected.append(prefix+"_FUTURE_OBSERVATION")

                elif stamp > current.observed_at:
                    rejected.append(prefix+"_OBSERVATION_POSTDATES_REFERENCE")

                elif evaluated_at-stamp >= maximum_age:
                    stale.append(prefix+"_STALE_OBSERVATION")

            expected = expected_bindings.get(member.zone_id)

            if expected is None:
                insufficient.append(prefix+"_EXPECTED_BINDING_MISSING")
                continue

            membership_result = assess_membership(
                member,
                expected_resource_id=expected.membership.resource_id,
                expected_formation=expected.membership.formation,
                expected_zone_id=expected.membership.zone_id,
                expected_component_id=expected.membership.component_id,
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
        state = ContinuityState.REJECTED
    elif conflicting:
        state = ContinuityState.CONFLICTING
    elif stale:
        state = ContinuityState.STALE
    elif insufficient:
        state = ContinuityState.INSUFFICIENT_EVIDENCE
    else:
        return ContinuityAssessment(
            ContinuityState.REVIEWABLE_REFERENCE,
            ("SEGMENTATION_CONTINUITY_REFERENCE_REVIEWABLE",),
            operation_id,
            pair_reference,
        )

    return ContinuityAssessment(
        state,
        tuple(dict.fromkeys(
            rejected+conflicting+stale+insufficient
        )),
        operation_id,
    )
