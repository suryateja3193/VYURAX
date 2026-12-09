"""Non-executing Layer 2 deny-enforcement planning.

Plans are descriptive reference artifacts. They are never
operational permissions, authenticated instructions or firewall
commands. This module cannot apply an enforcement plan.
"""

from dataclasses import dataclass, fields, is_dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum, StrEnum
from hashlib import sha256
import json

from backend.app.core.layer2_zones import ReferenceDecision

from backend.app.core.layer2_access_policy import (
    AccessAction,
    AccessEndpoint,
)

from backend.app.core.layer2_access_rules import (
    RuleEvaluationState,
)

from backend.app.core.layer2_access_inventory import (
    MAX_ACCESS_INVENTORY_RECORDS,
    AccessInventorySnapshot,
    AccessInventoryReference,
    AccessInventoryAssessment,
    AccessInventoryState,
    assess_access_inventory,
)


ENFORCEMENT_PLAN_SCHEMA_VERSION = 1
MAX_PLAN_REVISION = 2**63-1
MAX_PLAN_VALIDITY = timedelta(minutes=5)


class EnforcementPlanningState(StrEnum):
    CURRENT_REFERENCE = "CURRENT_REFERENCE"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    STALE = "STALE"
    CONFLICTING = "CONFLICTING"
    REJECTED = "REJECTED"


class PlannedDenyKind(StrEnum):
    EXPLICIT_DENY = "EXPLICIT_DENY"
    DEFAULT_DENY = "DEFAULT_DENY"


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
        or not 1 <= value <= MAX_PLAN_REVISION
    ):
        raise ValueError("Invalid plan revision")

    return value


def _timestamp(value):
    if (
        not isinstance(value, datetime)
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError("Invalid planning timestamp")

    return value.astimezone(timezone.utc)


def _digest_value(value):
    if (
        type(value) is not str
        or len(value) != 64
        or any(c not in "0123456789abcdef" for c in value)
    ):
        raise ValueError("Invalid evidence fingerprint")

    return value


def _authority(value):
    if value is not False:
        raise ValueError("Operational authority prohibited")


def _canonical(value):
    """Canonical structural representation, not authentication."""

    if isinstance(value, Enum):
        return {
            "enum": type(value).__name__,
            "value": value.value,
        }

    if isinstance(value, datetime):
        return _timestamp(value).isoformat()

    if is_dataclass(value):
        return {
            "contract": type(value).__name__,
            "fields": {
                field.name: _canonical(getattr(value, field.name))
                for field in fields(value)
            },
        }

    if type(value) is tuple:
        return [_canonical(item) for item in value]

    if value is None or type(value) in (str, int, bool):
        return value

    raise TypeError("Unsupported evidence representation")


def _fingerprint(value):
    encoded = json.dumps(
        _canonical(value),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")

    return sha256(encoded).hexdigest()


@dataclass(frozen=True, slots=True)
class EnforcementPlanReference:
    plan_id: str
    plan_revision: int
    inventory_reference: AccessInventoryReference
    execution_authorized: bool = False

    def __post_init__(self):
        _identity(self.plan_id, "plan_id")
        _revision(self.plan_revision)

        if type(self.inventory_reference) is not AccessInventoryReference:
            raise ValueError("Invalid inventory reference")

        _authority(self.execution_authorized)


@dataclass(frozen=True, slots=True)
class PlannedDeny:
    binding_id: str
    request_id: str
    principal_id: str
    source: AccessEndpoint
    destination: AccessEndpoint
    action: AccessAction
    policy_id: str
    policy_revision: int
    kind: PlannedDenyKind
    selected_rule_id: str | None
    evidence_fingerprint: str
    reference_decision: ReferenceDecision = ReferenceDecision.DENY
    execution_authorized: bool = False

    def __post_init__(self):
        for field in (
            "binding_id", "request_id",
            "principal_id", "policy_id",
        ):
            _identity(getattr(self, field), field)

        _revision(self.policy_revision)

        if (
            type(self.source) is not AccessEndpoint
            or type(self.destination) is not AccessEndpoint
        ):
            raise ValueError("Invalid planned endpoint")

        if type(self.action) is not AccessAction:
            raise ValueError("Invalid planned action")

        if type(self.kind) is not PlannedDenyKind:
            raise ValueError("Invalid planned deny classification")

        if self.kind is PlannedDenyKind.EXPLICIT_DENY:
            _identity(self.selected_rule_id, "selected_rule_id")

        elif self.selected_rule_id is not None:
            raise ValueError("Default deny cannot select a rule")

        _digest_value(self.evidence_fingerprint)

        if self.reference_decision is not ReferenceDecision.DENY:
            raise ValueError("Only deny references are supported")

        _authority(self.execution_authorized)

    @property
    def communication_authorized(self):
        return False

    @property
    def access_authorized(self):
        return False

    @property
    def firewall_modification_authorized(self):
        return False


@dataclass(frozen=True, slots=True)
class EnforcementPlan:
    plan_id: str
    plan_revision: int
    inventory_id: str
    inventory_revision: int
    created_at: datetime
    valid_until: datetime
    entries: tuple[PlannedDeny, ...]
    evidence_fingerprint: str
    schema_version: int = ENFORCEMENT_PLAN_SCHEMA_VERSION
    execution_authorized: bool = False

    def __post_init__(self):
        _identity(self.plan_id, "plan_id")
        _identity(self.inventory_id, "inventory_id")
        _revision(self.plan_revision)
        _revision(self.inventory_revision)

        if (
            type(self.schema_version) is not int
            or self.schema_version != ENFORCEMENT_PLAN_SCHEMA_VERSION
        ):
            raise ValueError("Invalid plan schema version")

        created = _timestamp(self.created_at)
        expires = _timestamp(self.valid_until)

        if not timedelta(0) < expires-created <= MAX_PLAN_VALIDITY:
            raise ValueError("Invalid plan validity window")

        object.__setattr__(self, "created_at", created)
        object.__setattr__(self, "valid_until", expires)

        if (
            type(self.entries) is not tuple
            or not 1 <= len(self.entries) <= MAX_ACCESS_INVENTORY_RECORDS
            or any(type(item) is not PlannedDeny for item in self.entries)
        ):
            raise ValueError("Invalid plan entries")

        identities = tuple(
            item.binding_id for item in self.entries
        )

        if identities != tuple(sorted(set(identities))):
            raise ValueError("Duplicate or unordered plan bindings")

        requests = {
            item.request_id for item in self.entries
        }

        if len(requests) != len(self.entries):
            raise ValueError("Duplicate planned request identity")

        _digest_value(self.evidence_fingerprint)
        _authority(self.execution_authorized)

    @property
    def reference_decision(self):
        return ReferenceDecision.DENY

    @property
    def access_authorized(self):
        return False

    @property
    def communication_authorized(self):
        return False

    @property
    def firewall_modification_authorized(self):
        return False

    @property
    def operationally_executable(self):
        return False


@dataclass(frozen=True, slots=True)
class EnforcementPlanAssessment:
    state: EnforcementPlanningState
    reason_codes: tuple[str, ...]
    inventory: AccessInventoryAssessment
    plan: EnforcementPlan | None = None

    @property
    def reference_consistent(self):
        return (
            self.state is EnforcementPlanningState.CURRENT_REFERENCE
            and self.plan is not None
        )

    @property
    def reference_decision(self):
        return ReferenceDecision.DENY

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

    @property
    def enforcement_performed(self):
        return False

    @property
    def operationally_executable(self):
        return False


PRECEDENCE = (
    EnforcementPlanningState.REJECTED,
    EnforcementPlanningState.CONFLICTING,
    EnforcementPlanningState.STALE,
    EnforcementPlanningState.INSUFFICIENT_EVIDENCE,
)


def _groups(inventory):
    result = {state: [] for state in PRECEDENCE}

    state = EnforcementPlanningState(inventory.state.value)

    if state in result:
        result[state].extend(
            f"INVENTORY:{reason}"
            for reason in inventory.reason_codes
        )

    return result


def _failure(groups, inventory):
    for state in PRECEDENCE:
        if groups[state]:
            reasons = tuple(dict.fromkeys(
                reason
                for category in PRECEDENCE
                for reason in groups[category]
            ))

            return EnforcementPlanAssessment(
                state=state,
                reason_codes=reasons,
                inventory=inventory,
                plan=None,
            )

    return None


def _validity(value):
    if (
        type(value) is not timedelta
        or not timedelta(0) < value <= MAX_PLAN_VALIDITY
    ):
        raise ValueError("Invalid requested plan validity")

    return value


def _evidence_deadlines(snapshot, maximum_age):
    yield snapshot.collected_at+maximum_age

    for item in snapshot.observations:
        yield item.request.requested_at+maximum_age

        if item.observation is not None:
            yield item.observation.observed_at+maximum_age
            yield item.observation.valid_until

        for rule in item.rules:
            yield rule.observed_at+maximum_age
            yield rule.valid_until

        for evidence in (
            item.source_evidence,
            item.destination_evidence,
        ):
            if evidence.topology is not None:
                yield evidence.topology.observed_at+maximum_age

            if evidence.membership is not None:
                yield evidence.membership.observed_at+maximum_age


def _normalized_evidence(snapshot, reference):
    """Sort identity-indexed collections before fingerprinting."""

    observations = tuple(
        (
            item.binding_id,
            item.request,
            item.observation,
            tuple(sorted(item.rules, key=lambda rule: rule.rule_id)),
            item.source_evidence,
            item.destination_evidence,
        )
        for item in sorted(
            snapshot.observations,
            key=lambda item: item.binding_id,
        )
    )

    entries = tuple(
        (
            item.binding,
            tuple(sorted(
                item.rule_references,
                key=lambda rule: rule.rule_id,
            )),
        )
        for item in sorted(
            reference.entries,
            key=lambda item: item.binding_id,
        )
    )

    return (
        snapshot.inventory_id,
        snapshot.inventory_revision,
        snapshot.collected_at,
        observations,
        reference.inventory_id,
        reference.inventory_revision,
        entries,
    )


def _entries(snapshot, reference, inventory):
    observations = {
        item.binding_id: item
        for item in snapshot.observations
    }

    references = {
        item.binding_id: item
        for item in reference.entries
    }

    result = []

    for assessment in inventory.item_assessments:
        identity = assessment.binding_id

        item = observations[identity]
        required = references[identity]
        rule_result = assessment.result.rules

        if rule_result.state is RuleEvaluationState.EXPLICIT_DENY:
            kind = PlannedDenyKind.EXPLICIT_DENY
        elif rule_result.state is RuleEvaluationState.DEFAULT_DENY:
            kind = PlannedDenyKind.DEFAULT_DENY
        else:
            raise ValueError("Noncurrent rule assessment")

        request = item.request

        evidence_fingerprint = _fingerprint((
            item.binding_id,
            request,
            item.observation,
            tuple(sorted(
                item.rules,
                key=lambda rule: rule.rule_id,
            )),
            item.source_evidence,
            item.destination_evidence,
            required.binding,
            tuple(sorted(
                required.rule_references,
                key=lambda rule: rule.rule_id,
            )),
        ))

        result.append(PlannedDeny(
            binding_id=identity,
            request_id=request.request_id,
            principal_id=request.principal_id,
            source=request.source,
            destination=request.destination,
            action=request.action,
            policy_id=required.binding.policy_reference.policy_id,
            policy_revision=(
                required.binding.policy_reference.expected_policy_revision
            ),
            kind=kind,
            selected_rule_id=rule_result.selected_rule_id,
            evidence_fingerprint=evidence_fingerprint,
        ))

    return tuple(sorted(
        result,
        key=lambda item: item.binding_id,
    ))


def build_enforcement_plan(
    snapshot: AccessInventorySnapshot,
    *,
    reference: EnforcementPlanReference,
    evaluated_at: datetime,
    maximum_age: timedelta,
    requested_validity: timedelta = MAX_PLAN_VALIDITY,
) -> EnforcementPlanAssessment:
    """Build a deny-only descriptive plan from current evidence."""

    if type(reference) is not EnforcementPlanReference:
        raise TypeError("Invalid enforcement plan reference")

    evaluated = _timestamp(evaluated_at)
    validity = _validity(requested_validity)

    inventory = assess_access_inventory(
        snapshot,
        reference=reference.inventory_reference,
        evaluated_at=evaluated,
        maximum_age=maximum_age,
    )

    groups = _groups(inventory)

    failure = _failure(groups, inventory)

    if failure is not None:
        return failure

    deadline = min(
        evaluated+validity,
        *_evidence_deadlines(snapshot, maximum_age),
    )

    if deadline <= evaluated:
        groups[EnforcementPlanningState.STALE].append(
            "NO_REMAINING_EVIDENCE_VALIDITY"
        )

        return _failure(groups, inventory)

    entries = _entries(
        snapshot,
        reference.inventory_reference,
        inventory,
    )

    if not (
        len(entries) ==
        inventory.consistent_records ==
        inventory.expected_records ==
        inventory.observed_records
    ):
        groups[EnforcementPlanningState.CONFLICTING].append(
            "INCOMPLETE_PLAN_ENTRY_INVENTORY"
        )

        return _failure(groups, inventory)

    plan = EnforcementPlan(
        plan_id=reference.plan_id,
        plan_revision=reference.plan_revision,
        inventory_id=snapshot.inventory_id,
        inventory_revision=snapshot.inventory_revision,
        created_at=evaluated,
        valid_until=deadline,
        entries=entries,
        evidence_fingerprint=_fingerprint(
            _normalized_evidence(
                snapshot,
                reference.inventory_reference,
            )
        ),
    )

    return EnforcementPlanAssessment(
        state=EnforcementPlanningState.CURRENT_REFERENCE,
        reason_codes=("CURRENT_NONEXECUTING_DENY_PLAN",),
        inventory=inventory,
        plan=plan,
    )


def revalidate_enforcement_plan(
    plan: EnforcementPlan,
    snapshot: AccessInventorySnapshot,
    *,
    reference: EnforcementPlanReference,
    evaluated_at: datetime,
    maximum_age: timedelta,
) -> EnforcementPlanAssessment:
    """Reassess evidence and detect changes to a supplied plan.

    Fingerprints establish structural consistency only.
    This is not signature verification or operational authority.
    """

    if type(plan) is not EnforcementPlan:
        raise TypeError("Invalid enforcement plan")

    if type(reference) is not EnforcementPlanReference:
        raise TypeError("Invalid enforcement plan reference")

    evaluated = _timestamp(evaluated_at)

    inventory = assess_access_inventory(
        snapshot,
        reference=reference.inventory_reference,
        evaluated_at=evaluated,
        maximum_age=maximum_age,
    )

    groups = _groups(inventory)

    rejected = groups[EnforcementPlanningState.REJECTED]
    conflicting = groups[EnforcementPlanningState.CONFLICTING]
    stale = groups[EnforcementPlanningState.STALE]

    if plan.created_at > evaluated:
        rejected.append("PLAN_FROM_FUTURE")

    if plan.valid_until <= evaluated:
        stale.append("PLAN_EXPIRED")

    if plan.plan_id != reference.plan_id:
        conflicting.append("PLAN_ID_MISMATCH")

    if plan.plan_revision > reference.plan_revision:
        conflicting.append("PLAN_REVISION_AHEAD")

    elif plan.plan_revision < reference.plan_revision:
        stale.append("PLAN_REVISION_BEHIND")

    if plan.inventory_id != reference.inventory_reference.inventory_id:
        conflicting.append("PLAN_INVENTORY_ID_MISMATCH")

    if plan.inventory_revision > reference.inventory_reference.inventory_revision:
        conflicting.append("PLAN_INVENTORY_REVISION_AHEAD")

    elif plan.inventory_revision < reference.inventory_reference.inventory_revision:
        stale.append("PLAN_INVENTORY_REVISION_BEHIND")

    if (
        snapshot.inventory_revision == plan.inventory_revision
        and snapshot.inventory_id == plan.inventory_id
    ):
        if plan.evidence_fingerprint != _fingerprint(
            _normalized_evidence(
                snapshot,
                reference.inventory_reference,
            )
        ):
            conflicting.append("PLAN_EVIDENCE_FINGERPRINT_MISMATCH")

    if snapshot.collected_at > plan.created_at:
        conflicting.append("PLAN_PREDATES_INVENTORY")

    # Never promote an inconsistent current inventory into a plan.
    if inventory.state is AccessInventoryState.CURRENT_REFERENCE:
        expected = _entries(
            snapshot,
            reference.inventory_reference,
            inventory,
        )

        if plan.entries != expected:
            conflicting.append("PLAN_ENTRY_CONTENT_MISMATCH")

        deadline = min(
            plan.created_at+MAX_PLAN_VALIDITY,
            *_evidence_deadlines(snapshot, maximum_age),
        )

        if plan.valid_until > deadline:
            conflicting.append("PLAN_VALIDITY_EXCEEDS_EVIDENCE")

    failure = _failure(groups, inventory)

    if failure is not None:
        return failure

    return EnforcementPlanAssessment(
        state=EnforcementPlanningState.CURRENT_REFERENCE,
        reason_codes=("REVALIDATED_NONEXECUTING_DENY_PLAN",),
        inventory=inventory,
        plan=plan,
    )
