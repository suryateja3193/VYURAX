"""Bounded offline Layer 2 access-policy inventory assessment.

Supplied observations and independent references are evaluated
without authenticating identities or installing enforcement rules.
Every result retains the existing default-deny reference.
"""

from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import StrEnum

from backend.app.core.layer2_zones import ReferenceDecision

from backend.app.core.layer2_access_policy import (
    AccessRequest,
    AccessPolicyObservation,
)

from backend.app.core.layer2_access_rules import (
    AccessRule,
    AccessRuleReference,
    MAX_POLICY_RULES,
)

from backend.app.core.layer2_access_binding import (
    AccessBindingReference,
    EndpointBindingEvidence,
    AccessBindingAssessment,
    assess_access_binding,
)


MAX_ACCESS_INVENTORY_RECORDS = 1024
MAX_ACCESS_INVENTORY_RULES = 8192
MAX_INVENTORY_REVISION = 2**63-1


class AccessInventoryState(StrEnum):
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


def _revision(value):
    if (
        type(value) is not int
        or not 1 <= value <= MAX_INVENTORY_REVISION
    ):
        raise ValueError("Invalid inventory revision")

    return value


def _timestamp(value):
    if (
        not isinstance(value, datetime)
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError("Invalid inventory timestamp")

    return value.astimezone(timezone.utc)


def _collection(values, expected, limit):
    if (
        type(values) is not tuple
        or len(values) > limit
        or any(type(value) is not expected for value in values)
    ):
        raise ValueError("Invalid bounded inventory collection")

    return values


def _authority(value):
    if value is not False:
        raise ValueError("Operational authority prohibited")


@dataclass(frozen=True, slots=True)
class AccessInventoryObservation:
    binding_id: str
    request: AccessRequest
    observation: AccessPolicyObservation | None
    rules: tuple[AccessRule, ...]
    source_evidence: EndpointBindingEvidence
    destination_evidence: EndpointBindingEvidence
    execution_authorized: bool = False

    def __post_init__(self):
        _identity(self.binding_id, "binding_id")

        if type(self.request) is not AccessRequest:
            raise ValueError("Invalid inventory access request")

        if (
            self.observation is not None
            and type(self.observation) is not AccessPolicyObservation
        ):
            raise ValueError("Invalid inventory policy observation")

        _collection(
            self.rules, AccessRule, MAX_POLICY_RULES,
        )

        if (
            type(self.source_evidence) is not EndpointBindingEvidence
            or type(self.destination_evidence) is not EndpointBindingEvidence
        ):
            raise ValueError("Invalid inventory endpoint evidence")

        _authority(self.execution_authorized)


@dataclass(frozen=True, slots=True)
class AccessInventoryEntryReference:
    binding: AccessBindingReference
    rule_references: tuple[AccessRuleReference, ...]
    execution_authorized: bool = False

    def __post_init__(self):
        if type(self.binding) is not AccessBindingReference:
            raise ValueError("Invalid inventory binding reference")

        _collection(
            self.rule_references,
            AccessRuleReference,
            MAX_POLICY_RULES,
        )

        _authority(self.execution_authorized)

    @property
    def binding_id(self):
        return self.binding.binding_id


@dataclass(frozen=True, slots=True)
class AccessInventorySnapshot:
    inventory_id: str
    inventory_revision: int
    collected_at: datetime
    observations: tuple[AccessInventoryObservation, ...]
    execution_authorized: bool = False

    def __post_init__(self):
        _identity(self.inventory_id, "inventory_id")
        _revision(self.inventory_revision)

        object.__setattr__(
            self, "collected_at",
            _timestamp(self.collected_at),
        )

        _collection(
            self.observations,
            AccessInventoryObservation,
            MAX_ACCESS_INVENTORY_RECORDS,
        )

        if sum(
            len(item.rules)
            for item in self.observations
        ) > MAX_ACCESS_INVENTORY_RULES:
            raise ValueError("Aggregate rule limit exceeded")

        _authority(self.execution_authorized)


@dataclass(frozen=True, slots=True)
class AccessInventoryReference:
    inventory_id: str
    inventory_revision: int
    entries: tuple[AccessInventoryEntryReference, ...]
    execution_authorized: bool = False

    def __post_init__(self):
        _identity(self.inventory_id, "inventory_id")
        _revision(self.inventory_revision)

        _collection(
            self.entries,
            AccessInventoryEntryReference,
            MAX_ACCESS_INVENTORY_RECORDS,
        )

        if sum(
            len(item.rule_references)
            for item in self.entries
        ) > MAX_ACCESS_INVENTORY_RULES:
            raise ValueError("Aggregate reference limit exceeded")

        _authority(self.execution_authorized)


@dataclass(frozen=True, slots=True)
class AccessInventoryItemAssessment:
    binding_id: str
    result: AccessBindingAssessment
    chronology_valid: bool

    @property
    def execution_authorized(self):
        return False


@dataclass(frozen=True, slots=True)
class AccessInventoryAssessment:
    state: AccessInventoryState
    reason_codes: tuple[str, ...]
    expected_records: int
    observed_records: int
    consistent_records: int
    missing_bindings: tuple[str, ...]
    unexpected_bindings: tuple[str, ...]
    duplicate_bindings: tuple[str, ...]
    item_assessments: tuple[AccessInventoryItemAssessment, ...]

    @property
    def reference_decision(self):
        return ReferenceDecision.DENY

    @property
    def inventory_consistent(self):
        return self.state is AccessInventoryState.CURRENT_REFERENCE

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
    def live_inventory_verified(self):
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
    AccessInventoryState.REJECTED,
    AccessInventoryState.CONFLICTING,
    AccessInventoryState.STALE,
    AccessInventoryState.INSUFFICIENT_EVIDENCE,
)


def _conflict(mapping, key, value):
    if key in mapping:
        return mapping[key] != value

    mapping[key] = value
    return False


def _duplicates(values):
    return tuple(sorted(
        key for key, count in Counter(values).items()
        if count > 1
    ))


def _resource_identity(endpoint):
    return (
        endpoint.formation,
        endpoint.zone_id,
        endpoint.component_id,
    )


def _observed_timestamps(item):
    yield item.request.requested_at

    if item.observation is not None:
        yield item.observation.observed_at

    for rule in item.rules:
        yield rule.observed_at

    for evidence in (
        item.source_evidence,
        item.destination_evidence,
    ):
        if evidence.topology is not None:
            yield evidence.topology.observed_at

        if evidence.membership is not None:
            yield evidence.membership.observed_at


def _expected_rule_content(rule):
    return (
        rule.expected_policy_revision,
        rule.expected_priority,
        rule.expected_principal_id,
        rule.expected_source,
        rule.expected_destination,
        rule.expected_action,
        rule.expected_evidence_reference,
        rule.expected_observed_at,
        rule.expected_valid_until,
    )


def _observed_rule_content(rule):
    return (
        rule.policy_revision,
        rule.priority,
        rule.principal_id,
        rule.source,
        rule.destination,
        rule.action,
        rule.evidence_reference,
        rule.observed_at,
        rule.valid_until,
    )


def assess_access_inventory(
    snapshot: AccessInventorySnapshot,
    *,
    reference: AccessInventoryReference,
    evaluated_at: datetime,
    maximum_age: timedelta,
) -> AccessInventoryAssessment:
    """Assess a bounded supplied policy inventory.

    Duplicate or unexpected entries cannot establish consistency.
    Global resource and policy identity checks are independent of
    individual binding assessment. No result grants authority.
    """

    if type(snapshot) is not AccessInventorySnapshot:
        raise TypeError("Invalid access inventory snapshot")

    if type(reference) is not AccessInventoryReference:
        raise TypeError("Invalid access inventory reference")

    evaluated = _timestamp(evaluated_at)

    if (
        type(maximum_age) is not timedelta
        or not timedelta(0) < maximum_age <= timedelta(days=1)
    ):
        raise ValueError("Invalid maximum_age")

    groups = {state: [] for state in PRECEDENCE}

    rejected = groups[AccessInventoryState.REJECTED]
    conflicting = groups[AccessInventoryState.CONFLICTING]
    stale = groups[AccessInventoryState.STALE]
    insufficient = groups[
        AccessInventoryState.INSUFFICIENT_EVIDENCE
    ]

    if snapshot.inventory_id != reference.inventory_id:
        conflicting.append("INVENTORY_ID_MISMATCH")

    if snapshot.inventory_revision > reference.inventory_revision:
        conflicting.append("INVENTORY_REVISION_AHEAD")
    elif snapshot.inventory_revision < reference.inventory_revision:
        stale.append("INVENTORY_REVISION_BEHIND")

    if snapshot.collected_at > evaluated:
        rejected.append("INVENTORY_FROM_FUTURE")
    elif evaluated-snapshot.collected_at > maximum_age:
        stale.append("INVENTORY_EXPIRED")

    if not snapshot.observations or not reference.entries:
        insufficient.append("EMPTY_INVENTORY_EVIDENCE")

    observed_counts = Counter(
        item.binding_id
        for item in snapshot.observations
    )

    expected_counts = Counter(
        item.binding_id
        for item in reference.entries
    )

    duplicate_bindings = tuple(sorted(
        set(_duplicates(
            item.binding_id
            for item in snapshot.observations
        ))
        | set(_duplicates(
            item.binding_id
            for item in reference.entries
        ))
    ))

    missing = tuple(sorted(
        set(expected_counts)-set(observed_counts)
    ))

    unexpected = tuple(sorted(
        set(observed_counts)-set(expected_counts)
    ))

    for identity in duplicate_bindings:
        conflicting.append(f"DUPLICATE_BINDING:{identity}")

    for identity in missing:
        insufficient.append(f"MISSING_BINDING:{identity}")

    for identity in unexpected:
        conflicting.append(f"UNEXPECTED_BINDING:{identity}")

    expected_requests = Counter(
        item.binding.policy_reference.expected_request_id
        for item in reference.entries
    )

    observed_requests = Counter(
        item.request.request_id
        for item in snapshot.observations
    )

    for identity, count in sorted(expected_requests.items()):
        if count > 1:
            conflicting.append(
                f"DUPLICATE_EXPECTED_REQUEST:{identity}"
            )

    for identity, count in sorted(observed_requests.items()):
        if count > 1:
            conflicting.append(
                f"DUPLICATE_OBSERVED_REQUEST:{identity}"
            )

    expected_resources = {}
    observed_resources = {}

    expected_policy_revisions = {}
    observed_policy_revisions = {}

    expected_rules = {}
    observed_rules = {}

    # Compare identity consistency across the independently
    # supplied inventory references.
    for item in reference.entries:
        policy = item.binding.policy_reference

        if _conflict(
            expected_policy_revisions,
            policy.policy_id,
            policy.expected_policy_revision,
        ):
            conflicting.append(
                f"EXPECTED_POLICY_REVISION_CONFLICT:{policy.policy_id}"
            )

        for endpoint in (
            item.binding.source.endpoint,
            item.binding.destination.endpoint,
        ):
            if _conflict(
                expected_resources,
                endpoint.resource_id,
                _resource_identity(endpoint),
            ):
                conflicting.append(
                    f"EXPECTED_RESOURCE_BINDING_CONFLICT:{endpoint.resource_id}"
                )

        for rule in item.rule_references:
            key = (
                rule.expected_policy_id,
                rule.rule_id,
            )

            if _conflict(
                expected_rules,
                key,
                _expected_rule_content(rule),
            ):
                conflicting.append(
                    f"EXPECTED_RULE_IDENTITY_CONFLICT:{key[0]}:{key[1]}"
                )

    chronology = {}

    # Validate identity and collection chronology even for
    # unmatched or duplicate observations.
    for item in snapshot.observations:
        valid = all(
            stamp <= snapshot.collected_at
            for stamp in _observed_timestamps(item)
        )

        if not valid:
            rejected.append(
                f"EVIDENCE_POSTDATES_INVENTORY:{item.binding_id}"
            )

        chronology[item.binding_id] = (
            chronology.get(item.binding_id, True) and valid
        )

        for endpoint in (
            item.request.source,
            item.request.destination,
        ):
            if _conflict(
                observed_resources,
                endpoint.resource_id,
                _resource_identity(endpoint),
            ):
                conflicting.append(
                    f"OBSERVED_RESOURCE_BINDING_CONFLICT:{endpoint.resource_id}"
                )

        if item.observation is not None:
            policy = item.observation

            if _conflict(
                observed_policy_revisions,
                policy.policy_id,
                policy.policy_revision,
            ):
                conflicting.append(
                    f"OBSERVED_POLICY_REVISION_CONFLICT:{policy.policy_id}"
                )

        for rule in item.rules:
            key = (
                rule.policy_id,
                rule.rule_id,
            )

            if _conflict(
                observed_rules,
                key,
                _observed_rule_content(rule),
            ):
                conflicting.append(
                    f"OBSERVED_RULE_IDENTITY_CONFLICT:{key[0]}:{key[1]}"
                )

    observed = {
        item.binding_id: item
        for item in snapshot.observations
        if observed_counts[item.binding_id] == 1
    }

    expected = {
        item.binding_id: item
        for item in reference.entries
        if expected_counts[item.binding_id] == 1
    }

    assessments = []
    consistent = 0

    for identity in sorted(set(observed) & set(expected)):
        item = observed[identity]
        required = expected[identity]

        result = assess_access_binding(
            item.request,
            observation=item.observation,
            rules=item.rules,
            rule_references=required.rule_references,
            source_evidence=item.source_evidence,
            destination_evidence=item.destination_evidence,
            reference=required.binding,
            evaluated_at=evaluated,
            maximum_age=maximum_age,
        )

        state = AccessInventoryState(result.state.value)

        if state in groups:
            groups[state].extend(
                f"ITEM:{identity}:{reason}"
                for reason in result.reason_codes
            )

        elif chronology[identity]:
            consistent += 1

        assessments.append(
            AccessInventoryItemAssessment(
                binding_id=identity,
                result=result,
                chronology_valid=chronology[identity],
            )
        )

    state = next(
        (
            candidate for candidate in PRECEDENCE
            if groups[candidate]
        ),
        AccessInventoryState.CURRENT_REFERENCE,
    )

    reasons = tuple(dict.fromkeys(
        reason
        for candidate in PRECEDENCE
        for reason in sorted(set(groups[candidate]))
    ))

    return AccessInventoryAssessment(
        state=state,
        reason_codes=reasons or (
            "CURRENT_DENY_INVENTORY_REFERENCE",
        ),
        expected_records=len(reference.entries),
        observed_records=len(snapshot.observations),
        consistent_records=consistent,
        missing_bindings=missing,
        unexpected_bindings=unexpected,
        duplicate_bindings=duplicate_bindings,
        item_assessments=tuple(assessments),
    )
