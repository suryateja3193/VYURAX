"""Non-executing firewall action lifecycle evidence assessment."""

from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import Enum
import hashlib
import json

from backend.app.core.firewall_execution_boundary import (
    FirewallPolicyReference,
    FirewallBoundaryEvidence,
    FirewallBoundaryState,
    FirewallExecutionBoundary,
    _identifier,
    _digest,
    _boot_id,
    _positive_integer,
    _utc,
)


class ActionStage(str, Enum):
    PROPOSED = "PROPOSED"
    APPROVED = "APPROVED"
    APPLIED = "APPLIED"
    REMOVED = "REMOVED"
    FAILED = "FAILED"


class FirewallLifecycleState(str, Enum):
    BLOCKED = "BLOCKED"
    INDETERMINATE = "INDETERMINATE"
    PROPOSAL_OBSERVED = "PROPOSAL_OBSERVED"
    APPROVAL_OBSERVED = "APPROVAL_OBSERVED"
    APPLICATION_OBSERVED = "APPLICATION_OBSERVED"
    REMOVAL_OBSERVED = "REMOVAL_OBSERVED"


LIFECYCLE_CHECKS = (
    "namespace_identity_verified",
    "laboratory_isolation_verified",
    "managed_action_scope_verified",
    "action_identity_verified",
    "audit_chain_verified",
)


@dataclass(frozen=True, slots=True)
class FirewallActionReference:
    """Expected identity for one externally defined managed action."""

    policy_fingerprint: str
    component_id: str
    action_id: str
    action_payload_digest: str
    namespace_inode: int
    boot_id: str

    def __post_init__(self):
        _digest(self.policy_fingerprint)
        _identifier(self.component_id)
        _identifier(self.action_id)
        _digest(self.action_payload_digest)
        _positive_integer(self.namespace_inode)
        _boot_id(self.boot_id)

    def payload(self):
        return {
            "schema_version": 1,
            "policy_fingerprint": self.policy_fingerprint,
            "component_id": self.component_id,
            "action_id": self.action_id,
            "action_payload_digest": self.action_payload_digest,
            "namespace_inode": self.namespace_inode,
            "boot_id": self.boot_id,
        }

    @property
    def fingerprint(self):
        payload = json.dumps(
            self.payload(),
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

        return hashlib.sha256(
            b"VYURAX:FIREWALL:ACTION:REFERENCE:V1"
            + bytes([0])
            + payload
        ).hexdigest()


@dataclass(frozen=True, slots=True)
class FirewallActionEvidence:
    """Supplied lifecycle measurements, not authenticated audit records."""

    action_reference_fingerprint: str
    policy_fingerprint: str
    component_id: str
    action_id: str
    observer_id: str
    boot_id: str
    observed_at: datetime

    action_payload_digest: str | None = None
    namespace_inode: int | None = None
    host_namespace_inode: int | None = None
    stage: ActionStage | None = None
    audit_record_digest: str | None = None

    namespace_identity_verified: bool | None = None
    laboratory_isolation_verified: bool | None = None
    managed_action_scope_verified: bool | None = None
    action_identity_verified: bool | None = None
    audit_chain_verified: bool | None = None

    approval_verified: bool | None = None
    application_verified: bool | None = None
    removal_verified: bool | None = None

    def __post_init__(self):
        _digest(self.action_reference_fingerprint)
        _digest(self.policy_fingerprint)
        _identifier(self.component_id)
        _identifier(self.action_id)
        _identifier(self.observer_id)
        _boot_id(self.boot_id)

        object.__setattr__(
            self, "observed_at", _utc(self.observed_at)
        )

        for value in (
            self.action_payload_digest,
            self.audit_record_digest,
        ):
            if value is not None:
                _digest(value)

        for value in (
            self.namespace_inode,
            self.host_namespace_inode,
        ):
            if value is not None:
                _positive_integer(value)

        if (
            self.stage is not None
            and type(self.stage) is not ActionStage
        ):
            raise ValueError("Invalid action lifecycle stage.")

        for name in (
            *LIFECYCLE_CHECKS,
            "approval_verified",
            "application_verified",
            "removal_verified",
        ):
            value = getattr(self, name)

            if value is not None and type(value) is not bool:
                raise ValueError("Invalid lifecycle measurement.")


@dataclass(frozen=True, slots=True)
class FirewallLifecycleAssessment:
    action_reference_fingerprint: str
    policy_fingerprint: str
    component_id: str
    action_id: str
    state: FirewallLifecycleState
    reasons: tuple[str, ...]
    evaluated_at: datetime

    @property
    def execution_authorized(self):
        return False

    @property
    def firewall_modification_authorized(self):
        return False

    @property
    def automatic_recovery_authorized(self):
        return False

    @property
    def audit_independently_authenticated(self):
        return False

    @property
    def enforcement_independently_verified(self):
        return False


class FirewallActionLifecycleEvaluator:
    """Assess supplied lifecycle evidence without performing actions."""

    @staticmethod
    def evaluate(
        policy,
        boundary_evidence,
        action_reference,
        action_evidence,
        *,
        evaluated_at,
        max_age,
    ):
        for item, expected in (
            (policy, FirewallPolicyReference),
            (boundary_evidence, FirewallBoundaryEvidence),
            (action_reference, FirewallActionReference),
            (action_evidence, FirewallActionEvidence),
        ):
            if type(item) is not expected:
                raise ValueError("Invalid lifecycle assessment input.")

        evaluated_at = _utc(evaluated_at)

        if (
            type(max_age) is not timedelta
            or max_age <= timedelta(0)
        ):
            raise ValueError("Positive freshness threshold required.")

        boundary = FirewallExecutionBoundary.evaluate(
            policy,
            boundary_evidence,
            evaluated_at=evaluated_at,
            max_age=max_age,
        )

        reference = action_reference
        evidence = action_evidence

        blocked = []
        unknown = []

        if boundary.state is FirewallBoundaryState.BLOCKED:
            blocked.append("FIREWALL_BOUNDARY_BLOCKED")

        elif boundary.state is FirewallBoundaryState.INDETERMINATE:
            unknown.append("FIREWALL_BOUNDARY_INDETERMINATE")

        if evidence.observed_at > evaluated_at:
            blocked.append("FUTURE_ACTION_EVIDENCE")

        elif evaluated_at - evidence.observed_at > max_age:
            blocked.append("STALE_ACTION_EVIDENCE")

        for name, actual, expected in (
            (
                "ACTION_POLICY_REFERENCE",
                reference.policy_fingerprint,
                policy.fingerprint,
            ),
            (
                "ACTION_REFERENCE",
                evidence.action_reference_fingerprint,
                reference.fingerprint,
            ),
            (
                "EVIDENCE_POLICY",
                evidence.policy_fingerprint,
                policy.fingerprint,
            ),
            (
                "REFERENCE_COMPONENT",
                reference.component_id,
                policy.component_id,
            ),
            (
                "EVIDENCE_COMPONENT",
                evidence.component_id,
                policy.component_id,
            ),
            (
                "ACTION_ID",
                evidence.action_id,
                reference.action_id,
            ),
            (
                "ACTION_PAYLOAD",
                evidence.action_payload_digest,
                reference.action_payload_digest,
            ),
            (
                "REFERENCE_BOOT",
                reference.boot_id,
                policy.boot_id,
            ),
            (
                "EVIDENCE_BOOT",
                evidence.boot_id,
                policy.boot_id,
            ),
            (
                "REFERENCE_NAMESPACE",
                reference.namespace_inode,
                policy.namespace_inode,
            ),
            (
                "EVIDENCE_NAMESPACE",
                evidence.namespace_inode,
                policy.namespace_inode,
            ),
            (
                "OBSERVER",
                evidence.observer_id,
                boundary_evidence.observer_id,
            ),
            (
                "HOST_NAMESPACE",
                evidence.host_namespace_inode,
                boundary_evidence.host_namespace_inode,
            ),
        ):
            if actual is None or expected is None:
                unknown.append(f"{name}_MISSING")

            elif actual != expected:
                blocked.append(f"{name}_MISMATCH")

        if evidence.host_namespace_inode == policy.namespace_inode:
            blocked.append("HOST_NAMESPACE_COLLISION")

        for name in LIFECYCLE_CHECKS:
            value = getattr(evidence, name)

            if value is False:
                blocked.append(f"{name.upper()}_FAILED")

            elif value is None:
                unknown.append(f"{name.upper()}_UNKNOWN")

        if evidence.audit_record_digest is None:
            unknown.append("AUDIT_RECORD_DIGEST_MISSING")

        stage = evidence.stage

        if stage is None:
            unknown.append("ACTION_STAGE_UNKNOWN")

        elif stage is ActionStage.FAILED:
            blocked.append("ACTION_FAILURE_OBSERVED")

        expected_measurements = {
            ActionStage.PROPOSED: (False, False, False),
            ActionStage.APPROVED: (True, False, False),
            ActionStage.APPLIED: (True, True, False),
            ActionStage.REMOVED: (True, True, True),
        }

        if stage in expected_measurements:
            fields = (
                "approval_verified",
                "application_verified",
                "removal_verified",
            )

            for name, expected in zip(
                fields, expected_measurements[stage]
            ):
                actual = getattr(evidence, name)

                if actual is None:
                    unknown.append(f"{name.upper()}_UNKNOWN")

                elif actual is not expected:
                    blocked.append(f"{name.upper()}_CONTRADICTION")

        if blocked:
            state = FirewallLifecycleState.BLOCKED

        elif unknown:
            state = FirewallLifecycleState.INDETERMINATE

        else:
            state = {
                ActionStage.PROPOSED:
                    FirewallLifecycleState.PROPOSAL_OBSERVED,
                ActionStage.APPROVED:
                    FirewallLifecycleState.APPROVAL_OBSERVED,
                ActionStage.APPLIED:
                    FirewallLifecycleState.APPLICATION_OBSERVED,
                ActionStage.REMOVED:
                    FirewallLifecycleState.REMOVAL_OBSERVED,
            }[stage]

        return FirewallLifecycleAssessment(
            action_reference_fingerprint=reference.fingerprint,
            policy_fingerprint=policy.fingerprint,
            component_id=policy.component_id,
            action_id=reference.action_id,
            state=state,
            reasons=tuple(blocked + unknown),
            evaluated_at=evaluated_at,
        )
