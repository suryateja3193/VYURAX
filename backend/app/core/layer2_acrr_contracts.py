"""Layer 2 ACRR offline remediation reference contracts.

Reference consistency never establishes operational remediation,
quarantine release, reintegration or trust restoration authority.
"""

from dataclasses import dataclass, replace
from datetime import datetime, timezone
from enum import StrEnum

from backend.app.core.component_manager import (
    SecurityComponent,
    ComponentRole,
    ComponentStatus,
)

from backend.app.core.layer2_zones import ReferenceDecision

from backend.app.core.layer2_aslfr_contracts import (
    RecoveryComponentReference,
    reference_from_snapshot,
)

from backend.app.core.acrr_remediation_evidence import (
    remediation_record_fingerprint,
)

from backend.app.models.acrr_models import (
    RemediationRecord,
    RemediationState,
)


ACRR_CONTRACT_VERSION = 1
MAX_GENERATION = 2**63-1


class RemediationContractState(StrEnum):
    CURRENT_REFERENCE = "CURRENT_REFERENCE"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    CONFLICTING = "CONFLICTING"
    REJECTED = "REJECTED"


class _ReferenceOnly:
    __slots__ = ()

    reference_decision = property(
        lambda self: ReferenceDecision.DENY
    )

    human_review_required = property(lambda self: True)
    execution_authorized = property(lambda self: False)
    remediation_authorized = property(lambda self: False)
    automatic_remediation_authorized = property(lambda self: False)
    reintegration_authorized = property(lambda self: False)
    trust_restoration_authorized = property(lambda self: False)
    quarantine_release_authorized = property(lambda self: False)
    component_mutation_authorized = property(lambda self: False)
    strategy_mutation_authorized = property(lambda self: False)
    configuration_mutation_authorized = property(lambda self: False)
    network_mutation_authorized = property(lambda self: False)
    firewall_modification_authorized = property(lambda self: False)
    communication_authorized = property(lambda self: False)
    ownership_acquisition_authorized = property(lambda self: False)
    ownership_release_authorized = property(lambda self: False)
    durable_journal_write_authorized = property(lambda self: False)
    durable_ownership_verified = property(lambda self: False)
    durable_revision_verified = property(lambda self: False)
    operational_evidence_authenticated = property(lambda self: False)
    operational_remediation_eligibility_established = property(
        lambda self: False
    )
    operational_remediation_completed = property(lambda self: False)
    live_quarantine_verified = property(lambda self: False)
    live_segmentation_verified = property(lambda self: False)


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


def _generation(value):
    if (
        type(value) is not int
        or not 1 <= value <= MAX_GENERATION
    ):
        raise ValueError("Invalid strategy generation")


@dataclass(frozen=True, slots=True)
class Layer2RemediationReference(_ReferenceOnly):
    remediation_id: str
    recovery_id: str
    target: RecoveryComponentReference
    active: RecoveryComponentReference
    remediation_record_sha256: str
    strategy_generation: int
    policy_version: str
    configuration_sha256: str
    policy_reference_sha256: str

    def __post_init__(self):
        for value in (
            self.remediation_id,
            self.recovery_id,
            self.policy_version,
        ):
            _identity(value)

        for value in (
            self.remediation_record_sha256,
            self.configuration_sha256,
            self.policy_reference_sha256,
        ):
            _digest(value)

        _generation(self.strategy_generation)

        for value in (self.target, self.active):
            if type(value) is not RecoveryComponentReference:
                raise TypeError("Invalid component reference")

        if self.target.component_id == self.active.component_id:
            raise ValueError("Component identity collision")

        if self.target.formation is not self.active.formation:
            raise ValueError("Cross-formation remediation denied")


@dataclass(frozen=True, slots=True)
class RemediationContractAssessment(_ReferenceOnly):
    state: RemediationContractState
    reason_codes: tuple[str, ...]
    reference: Layer2RemediationReference | None = None

    @property
    def reference_consistent(self):
        return (
            self.state is RemediationContractState.CURRENT_REFERENCE
            and self.reference is not None
        )


def remediation_reference_from_snapshots(
    record,
    target,
    active,
    *,
    configuration_sha256,
    policy_reference_sha256,
):
    if type(record) is not RemediationRecord:
        raise TypeError("Invalid remediation record")

    return Layer2RemediationReference(
        remediation_id=record.remediation_id,
        recovery_id=record.recovery_id,
        target=reference_from_snapshot(target),
        active=reference_from_snapshot(active),
        remediation_record_sha256=
            remediation_record_fingerprint(record),
        strategy_generation=record.strategy_generation,
        policy_version=record.policy_version,
        configuration_sha256=configuration_sha256,
        policy_reference_sha256=policy_reference_sha256,
    )


def assess_remediation_contract(
    record,
    target,
    active,
    *,
    reference,
    expected_remediation_id,
    expected_recovery_id,
    expected_strategy_generation,
    expected_policy_version,
    expected_configuration_sha256,
    expected_policy_reference_sha256,
    evaluated_at,
):
    """Assess a pre-remediation Layer 2 reference boundary."""

    if type(record) is not RemediationRecord:
        raise TypeError("Invalid remediation record")

    if (
        type(target) is not SecurityComponent
        or type(active) is not SecurityComponent
    ):
        raise TypeError("Invalid component snapshot")

    if (
        reference is not None
        and type(reference) is not Layer2RemediationReference
    ):
        raise TypeError("Invalid remediation reference")

    record = replace(record)
    target = replace(target)
    active = replace(active)

    for value in (
        expected_remediation_id,
        expected_recovery_id,
        expected_policy_version,
    ):
        _identity(value)

    for value in (
        expected_configuration_sha256,
        expected_policy_reference_sha256,
    ):
        _digest(value)

    _generation(expected_strategy_generation)
    evaluated_at = _utc(evaluated_at)

    rejected = []
    conflicting = []
    insufficient = []

    checks = (
        (
            type(record.layer_id) is int
            and record.layer_id == 2
            and type(target.layer_id) is int
            and target.layer_id == 2
            and type(active.layer_id) is int
            and active.layer_id == 2,
            "LAYER_SCOPE_MISMATCH",
        ),
        (
            target.component_id != active.component_id,
            "COMPONENT_ID_COLLISION",
        ),
        (
            target.formation is active.formation
            and record.formation == target.formation.value,
            "FORMATION_MISMATCH",
        ),
        (
            record.function == target.function
            == active.function == "network_segmentation",
            "FUNCTION_MISMATCH",
        ),
        (
            target.role is ComponentRole.STANDBY,
            "TARGET_NOT_STANDBY",
        ),
        (
            active.role is ComponentRole.ACTIVE,
            "ACTIVE_ROLE_MISMATCH",
        ),
        (
            target.standby_for == active.component_id
            and active.standby_for is None,
            "STANDBY_ASSIGNMENT_MISMATCH",
        ),
        (
            target.status in (
                ComponentStatus.FENCED,
                ComponentStatus.COMPROMISED,
            ),
            "TARGET_NOT_QUARANTINED",
        ),
        (
            target.config_verified is False,
            "TARGET_TRUST_NOT_INVALIDATED",
        ),
        (
            active.status is ComponentStatus.HEALTHY,
            "ACTIVE_COMPONENT_NOT_HEALTHY",
        ),
        (
            active.config_verified is True,
            "ACTIVE_CONFIGURATION_UNVERIFIED",
        ),
        (
            type(target.component_generation) is int
            and 0 <= target.component_generation < MAX_GENERATION,
            "TARGET_GENERATION_INVALID",
        ),
        (
            type(active.component_generation) is int
            and 0 <= active.component_generation <= MAX_GENERATION,
            "ACTIVE_GENERATION_INVALID",
        ),
        (
            record.state is RemediationState.EVIDENCE_PRESERVED,
            "REMEDIATION_PREPARATION_STATE_REQUIRED",
        ),
        (
            record.updated_at <= evaluated_at,
            "FUTURE_REMEDIATION_RECORD",
        ),
    )

    for valid, reason in checks:
        if not valid:
            rejected.append(reason)

    for actual, expected, reason in (
        (
            record.remediation_id,
            expected_remediation_id,
            "REMEDIATION_ID_MISMATCH",
        ),
        (
            record.recovery_id,
            expected_recovery_id,
            "RECOVERY_ID_MISMATCH",
        ),
        (
            record.component_id,
            target.component_id,
            "TARGET_ID_MISMATCH",
        ),
        (
            record.active_component_id,
            active.component_id,
            "ACTIVE_ID_MISMATCH",
        ),
        (
            record.component_generation,
            target.component_generation,
            "TARGET_GENERATION_MISMATCH",
        ),
        (
            record.active_component_generation,
            active.component_generation,
            "ACTIVE_GENERATION_MISMATCH",
        ),
        (
            record.strategy_generation,
            expected_strategy_generation,
            "STRATEGY_GENERATION_MISMATCH",
        ),
        (
            record.policy_version,
            expected_policy_version,
            "POLICY_VERSION_MISMATCH",
        ),
    ):
        if actual != expected:
            conflicting.append(reason)

    actual_reference = None

    if not rejected:
        try:
            actual_reference = remediation_reference_from_snapshots(
                record,
                target,
                active,
                configuration_sha256=
                    expected_configuration_sha256,
                policy_reference_sha256=
                    expected_policy_reference_sha256,
            )

        except (TypeError, ValueError):
            rejected.append("INVALID_COMPONENT_REFERENCE")

    if reference is None:
        insufficient.append("REMEDIATION_REFERENCE_MISSING")

    elif (
        actual_reference is not None
        and reference != actual_reference
    ):
        conflicting.append("REMEDIATION_REFERENCE_MISMATCH")

    if rejected:
        state = RemediationContractState.REJECTED

    elif conflicting:
        state = RemediationContractState.CONFLICTING

    elif insufficient:
        state = RemediationContractState.INSUFFICIENT_EVIDENCE

    else:
        return RemediationContractAssessment(
            RemediationContractState.CURRENT_REFERENCE,
            ("REMEDIATION_REFERENCE_CURRENT",),
            actual_reference,
        )

    return RemediationContractAssessment(
        state,
        tuple(dict.fromkeys(
            rejected+conflicting+insufficient
        )),
    )
