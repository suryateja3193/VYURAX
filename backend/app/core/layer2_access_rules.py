"""Bounded offline Layer 2 deny-rule evaluation.

No result grants access or authorizes operational enforcement.
"""

from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import StrEnum

from backend.app.core.layer2_zones import ReferenceDecision

from backend.app.core.layer2_membership import (
    MembershipVerificationState,
)

from backend.app.core.layer2_access_policy import (
    AccessAction,
    AccessEndpoint,
    AccessRequest,
    AccessPolicyObservation,
    AccessPolicyReference,
    AccessPolicyAssessment,
    AccessPolicyState,
    assess_access_policy,
)


MAX_POLICY_RULES = 1024
MAX_RULE_PRIORITY = 65535
MAX_RULE_REVISION = 2**63-1
MAX_RULE_VALIDITY = timedelta(days=1)


class RuleEvaluationState(StrEnum):
    EXPLICIT_DENY = "EXPLICIT_DENY"
    DEFAULT_DENY = "DEFAULT_DENY"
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


def _integer(value, minimum, maximum, field):
    if (
        type(value) is not int
        or not minimum <= value <= maximum
    ):
        raise ValueError(f"Invalid {field}")

    return value


def _timestamp(value, field):
    if (
        not isinstance(value, datetime)
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError(f"Invalid {field}")

    return value.astimezone(timezone.utc)


def _authority(value):
    if value is not False:
        raise ValueError("Operational authority is prohibited")


@dataclass(frozen=True, slots=True)
class AccessRule:
    rule_id: str
    policy_id: str
    policy_revision: int
    priority: int
    principal_id: str
    source: AccessEndpoint
    destination: AccessEndpoint
    action: AccessAction
    evidence_reference: str
    observed_at: datetime
    valid_until: datetime
    verification_state: MembershipVerificationState
    reference_decision: ReferenceDecision = ReferenceDecision.DENY
    execution_authorized: bool = False

    def __post_init__(self):
        for field in (
            "rule_id", "policy_id",
            "principal_id", "evidence_reference",
        ):
            _identity(getattr(self, field), field)

        _integer(
            self.policy_revision, 1,
            MAX_RULE_REVISION, "policy_revision",
        )

        _integer(
            self.priority, 0,
            MAX_RULE_PRIORITY, "priority",
        )

        if (
            type(self.source) is not AccessEndpoint
            or type(self.destination) is not AccessEndpoint
        ):
            raise ValueError("Invalid rule endpoint")

        if type(self.action) is not AccessAction:
            raise ValueError("Invalid rule action")

        if (
            type(self.verification_state)
            is not MembershipVerificationState
        ):
            raise ValueError("Invalid verification state")

        if self.reference_decision is not ReferenceDecision.DENY:
            raise ValueError("Only deny references are supported")

        observed = _timestamp(self.observed_at, "observed_at")
        expires = _timestamp(self.valid_until, "valid_until")

        if not timedelta(0) < expires-observed <= MAX_RULE_VALIDITY:
            raise ValueError("Invalid rule validity window")

        object.__setattr__(self, "observed_at", observed)
        object.__setattr__(self, "valid_until", expires)

        _authority(self.execution_authorized)

    @property
    def access_authorized(self):
        return False

    @property
    def communication_authorized(self):
        return False


@dataclass(frozen=True, slots=True)
class AccessRuleReference:
    rule_id: str
    expected_policy_id: str
    expected_policy_revision: int
    expected_priority: int
    expected_principal_id: str
    expected_source: AccessEndpoint
    expected_destination: AccessEndpoint
    expected_action: AccessAction
    expected_evidence_reference: str
    expected_observed_at: datetime
    expected_valid_until: datetime
    execution_authorized: bool = False

    def __post_init__(self):
        for field in (
            "rule_id",
            "expected_policy_id",
            "expected_principal_id",
            "expected_evidence_reference",
        ):
            _identity(getattr(self, field), field)

        _integer(
            self.expected_policy_revision,
            1, MAX_RULE_REVISION,
            "expected_policy_revision",
        )

        _integer(
            self.expected_priority,
            0, MAX_RULE_PRIORITY,
            "expected_priority",
        )

        if (
            type(self.expected_source) is not AccessEndpoint
            or type(self.expected_destination) is not AccessEndpoint
        ):
            raise ValueError("Invalid expected rule endpoint")

        if type(self.expected_action) is not AccessAction:
            raise ValueError("Invalid expected action")

        observed = _timestamp(
            self.expected_observed_at,
            "expected_observed_at",
        )

        expires = _timestamp(
            self.expected_valid_until,
            "expected_valid_until",
        )

        if not timedelta(0) < expires-observed <= MAX_RULE_VALIDITY:
            raise ValueError("Invalid expected validity window")

        object.__setattr__(
            self, "expected_observed_at", observed,
        )

        object.__setattr__(
            self, "expected_valid_until", expires,
        )

        _authority(self.execution_authorized)


@dataclass(frozen=True, slots=True)
class RuleEvaluation:
    state: RuleEvaluationState
    reason_codes: tuple[str, ...]
    policy_assessment: AccessPolicyAssessment
    matched_rule_ids: tuple[str, ...] = ()
    selected_rule_id: str | None = None

    @property
    def reference_decision(self):
        return ReferenceDecision.DENY

    @property
    def reference_consistent(self):
        return self.state in {
            RuleEvaluationState.EXPLICIT_DENY,
            RuleEvaluationState.DEFAULT_DENY,
        }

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


def _collection(values, expected, field):
    if (
        type(values) is not tuple
        or len(values) > MAX_POLICY_RULES
        or any(type(value) is not expected for value in values)
    ):
        raise ValueError(f"Invalid {field}")

    return values


def _matches(rule, request):
    return (
        rule.principal_id == request.principal_id
        and rule.source == request.source
        and rule.destination == request.destination
        and rule.action is request.action
    )


def evaluate_access_rules(
    request: AccessRequest,
    *,
    observation: AccessPolicyObservation | None,
    policy_reference: AccessPolicyReference,
    rules: tuple[AccessRule, ...],
    references: tuple[AccessRuleReference, ...],
    evaluated_at: datetime,
    maximum_age: timedelta,
) -> RuleEvaluation:
    """Evaluate supplied deny-only rules without executing them.

    Lower numerical priority is selected first.
    Equal priorities are ordered by rule identity.
    All evidence failures retain the default-deny decision.
    """

    rules = _collection(rules, AccessRule, "rules")

    references = _collection(
        references, AccessRuleReference, "references",
    )

    policy = assess_access_policy(
        request,
        observation=observation,
        reference=policy_reference,
        evaluated_at=evaluated_at,
        maximum_age=maximum_age,
    )

    evaluated = _timestamp(evaluated_at, "evaluated_at")

    rejected = []
    conflicting = []
    stale = []
    insufficient = []

    dispositions = {
        AccessPolicyState.REJECTED: rejected,
        AccessPolicyState.CONFLICTING: conflicting,
        AccessPolicyState.STALE: stale,
        AccessPolicyState.INSUFFICIENT_EVIDENCE: insufficient,
    }

    if policy.state in dispositions:
        dispositions[policy.state].extend(
            f"POLICY:{reason}"
            for reason in policy.reason_codes
        )

    rule_counts = Counter(rule.rule_id for rule in rules)

    reference_counts = Counter(
        item.rule_id for item in references
    )

    for identity in sorted(rule_counts):
        if rule_counts[identity] > 1:
            conflicting.append(f"DUPLICATE_RULE:{identity}")

    for identity in sorted(reference_counts):
        if reference_counts[identity] > 1:
            conflicting.append(f"DUPLICATE_REFERENCE:{identity}")

    rule_map = {
        rule.rule_id: rule
        for rule in rules
        if rule_counts[rule.rule_id] == 1
    }

    reference_map = {
        item.rule_id: item
        for item in references
        if reference_counts[item.rule_id] == 1
    }

    for identity in sorted(set(reference_counts)-set(rule_counts)):
        insufficient.append(f"MISSING_RULE:{identity}")

    for identity in sorted(set(rule_counts)-set(reference_counts)):
        conflicting.append(f"UNEXPECTED_RULE:{identity}")

    # Inspect declared evidence states for all supplied rules,
    # including unmatched and ambiguous observations.
    for rule in sorted(
        rules,
        key=lambda item: (
            item.rule_id,
            item.verification_state.value,
            item.policy_revision,
        ),
    ):
        identity = rule.rule_id
        declared = rule.verification_state.value

        if declared == "REJECTED":
            rejected.append(f"RULE_REJECTED:{identity}")
        elif declared == "CONFLICTING":
            conflicting.append(f"RULE_CONFLICTING:{identity}")
        elif declared == "STALE":
            stale.append(f"RULE_STALE:{identity}")
        elif declared != "VERIFIED":
            insufficient.append(f"RULE_UNVERIFIED:{identity}")

        if rule.observed_at > evaluated:
            rejected.append(f"RULE_FROM_FUTURE:{identity}")
        elif evaluated-rule.observed_at > maximum_age:
            stale.append(f"RULE_EXPIRED:{identity}")

        if evaluated >= rule.valid_until:
            stale.append(f"RULE_VALIDITY_EXPIRED:{identity}")

        if rule.observed_at > request.requested_at:
            insufficient.append(f"RULE_POSTDATES_REQUEST:{identity}")

        if rule.policy_id != policy_reference.policy_id:
            conflicting.append(f"RULE_POLICY_MISMATCH:{identity}")

        if rule.policy_revision > policy_reference.expected_policy_revision:
            conflicting.append(f"RULE_REVISION_AHEAD:{identity}")

        elif rule.policy_revision < policy_reference.expected_policy_revision:
            stale.append(f"RULE_REVISION_BEHIND:{identity}")

    matched = []

    for identity in sorted(
        set(rule_map) & set(reference_map)
    ):
        rule = rule_map[identity]
        expected = reference_map[identity]

        checks = (
            (
                expected.expected_policy_id ==
                    policy_reference.policy_id,
                "REFERENCE_POLICY_MISMATCH",
            ),
            (
                expected.expected_policy_revision ==
                    policy_reference.expected_policy_revision,
                "REFERENCE_REVISION_MISMATCH",
            ),
            (
                rule.policy_id == expected.expected_policy_id,
                "RULE_POLICY_REFERENCE_MISMATCH",
            ),
            (
                rule.priority == expected.expected_priority,
                "RULE_PRIORITY_MISMATCH",
            ),
            (
                rule.principal_id == expected.expected_principal_id,
                "RULE_PRINCIPAL_MISMATCH",
            ),
            (
                rule.source == expected.expected_source,
                "RULE_SOURCE_MISMATCH",
            ),
            (
                rule.destination == expected.expected_destination,
                "RULE_DESTINATION_MISMATCH",
            ),
            (
                rule.action is expected.expected_action,
                "RULE_ACTION_MISMATCH",
            ),
            (
                rule.evidence_reference ==
                    expected.expected_evidence_reference,
                "RULE_EVIDENCE_MISMATCH",
            ),
            (
                rule.observed_at == expected.expected_observed_at,
                "RULE_OBSERVATION_TIME_MISMATCH",
            ),
            (
                rule.valid_until == expected.expected_valid_until,
                "RULE_VALIDITY_MISMATCH",
            ),
        )

        for valid, reason in checks:
            if not valid:
                conflicting.append(f"{reason}:{identity}")

        if rule.policy_revision > expected.expected_policy_revision:
            conflicting.append(f"RULE_REFERENCE_REVISION_AHEAD:{identity}")

        elif rule.policy_revision < expected.expected_policy_revision:
            stale.append(f"RULE_REFERENCE_REVISION_BEHIND:{identity}")

        if _matches(rule, request):
            matched.append(rule)

    if rejected:
        state = RuleEvaluationState.REJECTED
    elif conflicting:
        state = RuleEvaluationState.CONFLICTING
    elif stale:
        state = RuleEvaluationState.STALE
    elif insufficient:
        state = RuleEvaluationState.INSUFFICIENT_EVIDENCE
    elif matched:
        state = RuleEvaluationState.EXPLICIT_DENY
    else:
        state = RuleEvaluationState.DEFAULT_DENY

    reasons = tuple(
        reason
        for group in (
            rejected, conflicting, stale, insufficient,
        )
        for reason in sorted(set(group))
    )

    selected = None
    matching_ids = ()

    if state is RuleEvaluationState.EXPLICIT_DENY:
        ordered = sorted(
            matched,
            key=lambda rule: (rule.priority, rule.rule_id),
        )

        selected = ordered[0].rule_id

        matching_ids = tuple(
            rule.rule_id for rule in ordered
        )

        reasons = ("MATCHING_DENY_RULE",)

    elif state is RuleEvaluationState.DEFAULT_DENY:
        reasons = ("NO_MATCHING_RULE_DEFAULT_DENY",)

    return RuleEvaluation(
        state=state,
        reason_codes=reasons,
        policy_assessment=policy,
        matched_rule_ids=matching_ids,
        selected_rule_id=selected,
    )
