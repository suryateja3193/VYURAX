"""Offline Layer 2 ACRR segmentation continuity references.

This module does not modify network topology, release quarantine,
restore trust, reintegrate components or execute remediation.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import StrEnum

from backend.app.core.layer2_aslfr_health import MAX_HEALTH_AGE

from backend.app.core.layer2_aslfr_continuity import (
    ZoneContinuityReference,
    ZonePolicyReference,
    default_deny_inventory,
)

from backend.app.core.layer2_acrr_contracts import (
    Layer2RemediationReference,
)

from backend.app.core.layer2_acrr_ownership import (
    RemediationOwnershipState,
    assess_remediation_ownership,
    _OwnershipReferenceOnly,
)


ACRR_CONTINUITY_VERSION = 1

CONTINUITY_ASSERTIONS = (
    "formation_isolation_reported",
    "quarantine_isolation_reported",
    "target_participation_excluded",
    "active_component_preserved",
    "trusted_configuration_compatible",
    "rollback_configuration_compatible",
    "transition_default_deny_preserved",
    "quarantine_release_deferred",
)


class RemediationContinuityState(StrEnum):
    REVIEWABLE_REFERENCE = "REVIEWABLE_REFERENCE"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    STALE = "STALE"
    CONFLICTING = "CONFLICTING"
    REJECTED = "REJECTED"


class _ContinuityReferenceOnly(_OwnershipReferenceOnly):
    __slots__ = ()

    operational_continuity_established = property(lambda self: False)
    operational_segmentation_verified = property(lambda self: False)
    live_topology_verified = property(lambda self: False)
    live_policy_verified = property(lambda self: False)
    live_configuration_verified = property(lambda self: False)
    routing_modification_authorized = property(lambda self: False)
    topology_mutation_authorized = property(lambda self: False)
    membership_mutation_authorized = property(lambda self: False)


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
    if type(value) is not int or not 1 <= value <= 2**63-1:
        raise ValueError("Invalid reference revision")


@dataclass(frozen=True, slots=True)
class RemediationContinuityReference(_ContinuityReferenceOnly):
    remediation: Layer2RemediationReference
    operation_id: str
    observer_id: str
    observed_at: datetime
    topology_revision: int
    policy_revision: int
    policy_sha256: str
    evidence_sha256: str
    coordination_evidence_sha256: str
    trusted_configuration_sha256: str
    rollback_configuration_sha256: str
    zone_bindings: tuple[ZoneContinuityReference, ...]
    policy_pairs: tuple[ZonePolicyReference, ...]
    formation_isolation_reported: bool | None
    quarantine_isolation_reported: bool | None
    target_participation_excluded: bool | None
    active_component_preserved: bool | None
    trusted_configuration_compatible: bool | None
    rollback_configuration_compatible: bool | None
    transition_default_deny_preserved: bool | None
    quarantine_release_deferred: bool | None

    def __post_init__(self):
        if type(self.remediation) is not Layer2RemediationReference:
            raise TypeError("Invalid remediation reference")

        _identity(self.operation_id)
        _identity(self.observer_id)

        object.__setattr__(
            self, "observed_at", _utc(self.observed_at)
        )

        _revision(self.topology_revision)
        _revision(self.policy_revision)

        for name in (
            "policy_sha256",
            "evidence_sha256",
            "coordination_evidence_sha256",
            "trusted_configuration_sha256",
            "rollback_configuration_sha256",
        ):
            _digest(getattr(self, name))

        for name, model, maximum in (
            ("zone_bindings", ZoneContinuityReference, 24),
            ("policy_pairs", ZonePolicyReference, 288),
        ):
            values = getattr(self, name)

            if type(values) is not tuple or len(values) > maximum:
                raise ValueError("Invalid reference inventory")

            if any(type(item) is not model for item in values):
                raise TypeError("Invalid inventory reference")

        for name in CONTINUITY_ASSERTIONS:
            value = getattr(self, name)

            if value is not None and type(value) is not bool:
                raise TypeError("Invalid continuity assertion")


@dataclass(frozen=True, slots=True)
class RemediationContinuityAssessment(_ContinuityReferenceOnly):
    state: RemediationContinuityState
    reason_codes: tuple[str, ...]
    operation_id: str
    reference: Layer2RemediationReference | None = None

    @property
    def reviewable(self):
        return (
            self.state is
                RemediationContinuityState.REVIEWABLE_REFERENCE
            and self.reference is not None
        )


def assess_remediation_continuity(
    record,
    target,
    active,
    *,
    continuity,
    expected_continuity,
    expected_continuity_observer,
    expected_topology_revision,
    expected_policy_revision,
    expected_rollback_configuration_sha256,
    **ownership_inputs,
):
    """Reassess the complete ACRR ownership and continuity references."""

    _identity(expected_continuity_observer)
    _revision(expected_topology_revision)
    _revision(expected_policy_revision)
    _digest(expected_rollback_configuration_sha256)

    prior = assess_remediation_ownership(
        record, target, active, **ownership_inputs
    )

    evaluated_at = _utc(ownership_inputs["evaluated_at"])
    maximum_age = ownership_inputs["maximum_age"]
    operation_id = ownership_inputs["operation_id"]
    reference = ownership_inputs["reference"]

    if (
        type(maximum_age) is not timedelta
        or not timedelta(0) < maximum_age <= MAX_HEALTH_AGE
    ):
        raise ValueError("Invalid evidence freshness threshold")

    rejected, conflicting, stale, insufficient = [], [], [], []

    buckets = {
        "REJECTED": rejected,
        "CONFLICTING": conflicting,
        "STALE": stale,
        "INSUFFICIENT_EVIDENCE": insufficient,
    }

    if prior.state is not RemediationOwnershipState.REVIEWABLE_REFERENCE:
        buckets[prior.state.value].extend(
            "OWNERSHIP:"+reason for reason in prior.reason_codes
        )

    expected_coordination = ownership_inputs["expected_coordination"]

    health_observers = {
        observation.observer_id
        for name in (
            "target_health", "expected_target_health",
            "active_health", "expected_active_health",
        )
        if ownership_inputs[name] is not None
        for observation in ownership_inputs[name].observations
    }

    previous_observers = health_observers | {
        ownership_inputs["expected_readiness_observer"],
        ownership_inputs["expected_ownership_observer"],
        ownership_inputs["expected_coordination_observer"],
    }

    if expected_continuity_observer in previous_observers:
        rejected.append("CONTINUITY_OBSERVER_COLLISION")

    if type(expected_continuity) is not RemediationContinuityReference:
        raise TypeError("Invalid expected continuity")

    if continuity is None:
        insufficient.append("CONTINUITY_REFERENCE_MISSING")
        references = (("EXPECTED", expected_continuity),)
    else:
        if type(continuity) is not RemediationContinuityReference:
            raise TypeError("Invalid supplied continuity")

        if continuity != expected_continuity:
            conflicting.append("CONTINUITY_REFERENCE_MISMATCH")

        references = (
            ("SUPPLIED", continuity),
            ("EXPECTED", expected_continuity),
        )

    expected_pairs = {
        (item.source_zone, item.destination_zone): item
        for item in default_deny_inventory()
    }

    expected_zones = {
        zone for pair in expected_pairs for zone in pair
    }

    def freshness(label, observed_at):
        if observed_at > evaluated_at:
            rejected.append(label+"_FUTURE")
        elif evaluated_at-observed_at >= maximum_age:
            stale.append(label+"_STALE")

    for label, item in references:
        freshness(label, item.observed_at)

        if item.observed_at < expected_coordination.observed_at:
            rejected.append(label+"_PREDATES_COORDINATION")

        if reference is not None and item.remediation != reference:
            conflicting.append(label+"_REMEDIATION_MISMATCH")

        if (
            item.operation_id != operation_id
            or item.remediation.remediation_id != operation_id
            or item.remediation.recovery_id
                != ownership_inputs["expected_recovery_id"]
        ):
            conflicting.append(label+"_IDENTITY_MISMATCH")

        if item.observer_id != expected_continuity_observer:
            conflicting.append(label+"_OBSERVER_MISMATCH")

        if item.topology_revision != expected_topology_revision:
            conflicting.append(label+"_TOPOLOGY_REVISION_MISMATCH")

        if item.policy_revision != expected_policy_revision:
            conflicting.append(label+"_POLICY_REVISION_MISMATCH")

        if (
            item.policy_sha256
            != ownership_inputs["expected_policy_reference_sha256"]
        ):
            conflicting.append(label+"_POLICY_FINGERPRINT_MISMATCH")

        if (
            item.coordination_evidence_sha256
            != expected_coordination.evidence_sha256
        ):
            conflicting.append(label+"_COORDINATION_EVIDENCE_MISMATCH")

        if (
            item.trusted_configuration_sha256
            != ownership_inputs["expected_configuration_sha256"]
        ):
            conflicting.append(label+"_TRUSTED_CONFIGURATION_MISMATCH")

        if (
            item.rollback_configuration_sha256
            != expected_rollback_configuration_sha256
        ):
            conflicting.append(label+"_ROLLBACK_CONFIGURATION_MISMATCH")

        for name in CONTINUITY_ASSERTIONS:
            value = getattr(item, name)

            if value is False:
                rejected.append(label+"_"+name.upper()+"_FALSE")
            elif value is None:
                insufficient.append(label+"_"+name.upper()+"_UNKNOWN")

        pairs = {}

        for policy in item.policy_pairs:
            key = (policy.source_zone, policy.destination_zone)

            if key in pairs:
                conflicting.append(label+"_DUPLICATE_POLICY_PAIR")

            pairs[key] = policy

            if key not in expected_pairs:
                rejected.append(label+"_UNEXPECTED_POLICY_PAIR")
            elif policy != expected_pairs[key]:
                rejected.append(label+"_NONDEFAULT_POLICY")

        if expected_pairs.keys()-pairs.keys():
            insufficient.append(label+"_POLICY_INVENTORY_INCOMPLETE")

        zones = set()
        resources = set()
        membership_ids = set()
        topology_ids = set()

        for binding in item.zone_bindings:
            membership = binding.membership
            topology = binding.topology

            zone = membership.zone_id

            if zone in zones:
                conflicting.append(label+"_DUPLICATE_ZONE")

            zones.add(zone)

            for identity, inventory, reason in (
                (
                    membership.resource_id,
                    resources,
                    "DUPLICATE_RESOURCE",
                ),
                (
                    membership.membership_id,
                    membership_ids,
                    "DUPLICATE_MEMBERSHIP",
                ),
                (
                    topology.topology_id,
                    topology_ids,
                    "DUPLICATE_TOPOLOGY",
                ),
            ):
                if identity in inventory:
                    conflicting.append(label+"_"+reason)

                inventory.add(identity)

            if zone not in expected_zones:
                rejected.append(label+"_UNEXPECTED_ZONE")

            if (
                topology.zone_id != zone
                or topology.formation != membership.formation
                or topology.resource_id != membership.resource_id
                or topology.component_binding != membership.component_id
            ):
                conflicting.append(label+"_ZONE_BINDING_MISMATCH")

            if topology.topology_revision != item.topology_revision:
                conflicting.append(label+"_ZONE_TOPOLOGY_REVISION_MISMATCH")

            if membership.policy_revision != item.policy_revision:
                conflicting.append(label+"_ZONE_POLICY_REVISION_MISMATCH")

            for model in (membership, topology):
                freshness(label+"_ZONE", model.observed_at)

                if model.observed_at > item.observed_at:
                    rejected.append(label+"_ZONE_POSTDATES_CONTINUITY")

                state = model.verification_state.value.upper()

                if state == "VERIFIED":
                    continue
                elif state == "STALE":
                    stale.append(label+"_ZONE_STALE")
                elif state == "CONFLICTING":
                    conflicting.append(label+"_ZONE_CONFLICTING")
                elif state == "REJECTED":
                    rejected.append(label+"_ZONE_REJECTED")
                else:
                    insufficient.append(label+"_ZONE_UNVERIFIED")

            if membership.component_id == target.component_id:
                rejected.append(label+"_QUARANTINED_TARGET_ZONE_BINDING")

            if (
                membership.formation == item.remediation.active.formation
                and membership.component_id != active.component_id
            ):
                conflicting.append(label+"_ACTIVE_ZONE_BINDING_MISMATCH")

        if expected_zones-zones:
            insufficient.append(label+"_ZONE_INVENTORY_INCOMPLETE")

    if rejected:
        state = RemediationContinuityState.REJECTED
    elif conflicting:
        state = RemediationContinuityState.CONFLICTING
    elif stale:
        state = RemediationContinuityState.STALE
    elif insufficient:
        state = RemediationContinuityState.INSUFFICIENT_EVIDENCE
    else:
        return RemediationContinuityAssessment(
            RemediationContinuityState.REVIEWABLE_REFERENCE,
            ("REMEDIATION_CONTINUITY_REFERENCE_REVIEWABLE",),
            operation_id,
            reference,
        )

    return RemediationContinuityAssessment(
        state,
        tuple(dict.fromkeys(
            rejected+conflicting+stale+insufficient
        )),
        operation_id,
    )
