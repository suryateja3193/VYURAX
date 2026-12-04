"""Read-only generation-binding validation contracts for ACRR.

These utilities validate supplied snapshots and matching identities.
They do not establish snapshot freshness, authenticate evidence,
authorize operators, acquire operation ownership, or restore trust.

Operational callers must obtain authoritative state and revalidate
all relevant security conditions within the final transaction.
"""

from dataclasses import dataclass, replace

from backend.app.core.component_manager import (
    ComponentManager,
    ComponentRole,
    SecurityComponent,
)
from backend.app.core.event_store import EventStore
from backend.app.models.acrr_models import (
    RemediationRecord,
    TrustVerificationResult,
    ReintegrationApproval,
    _require_generation,
    _require_sha256_digest,
)


_GENERATION_FIELDS = (
    "component_generation",
    "active_component_generation",
    "strategy_generation",
)

_OPERATION_BINDING_FIELDS = (
    "component_id",
    "active_component_id",
    "component_generation",
    "active_component_generation",
    "strategy_generation",
    "policy_version",
)


def _require_canonical_identifier(
    value: str,
    field_name: str,
) -> None:
    """Require an exact, canonical identifier at the trust boundary."""

    if (
        type(value) is not str
        or not value.strip()
        or value != value.strip()
        or "\x00" in value
    ):
        raise ValueError(
            f"{field_name} must be a non-empty canonical string "
            "without surrounding whitespace or NUL characters."
        )

    try:
        value.encode("utf-8")

    except UnicodeEncodeError as exc:
        raise ValueError(
            f"{field_name} must be valid UTF-8 text."
        ) from exc


def _require_canonical_digest(
    value: str,
    field_name: str,
) -> None:
    """Require a canonical SHA-256 digest without type coercion."""

    if type(value) is not str:
        raise ValueError(
            f"{field_name} must be a canonical SHA-256 digest."
        )

    _require_sha256_digest(value, field_name)


@dataclass(frozen=True, slots=True)
class TrustGenerationContext:
    """Immutable generation context derived from supplied snapshots.

    Construction does not establish the authority or freshness
    of those snapshots and does not grant authorization.
    """

    component_id: str
    active_component_id: str
    formation: str
    layer_id: int
    function: str

    component_generation: int
    active_component_generation: int
    strategy_generation: int

    active_strategy_id: str
    strategy_configuration_digest: str
    policy_version: str

    def __post_init__(self) -> None:

        for name in (
            "component_id",
            "active_component_id",
            "function",
            "active_strategy_id",
            "policy_version",
        ):
            _require_canonical_identifier(
                getattr(self, name),
                name,
            )

        if self.component_id == self.active_component_id:
            raise ValueError(
                "Remediation target and active component "
                "must be different."
            )

        if (
            type(self.formation) is not str
            or self.formation not in ("primary", "secondary")
        ):
            raise ValueError("Invalid trust-context formation.")

        if (
            type(self.layer_id) is not int
            or not 1 <= self.layer_id <= 8
        ):
            raise ValueError("Invalid trust-context layer_id.")

        for name in _GENERATION_FIELDS:
            _require_generation(
                getattr(self, name),
                name,
            )

        if self.strategy_generation == 0:
            raise ValueError(
                "Trust context requires an established "
                "strategy generation."
            )

        _require_canonical_digest(
            self.strategy_configuration_digest,
            "strategy_configuration_digest",
        )


def build_trust_generation_context(
    target: SecurityComponent,
    active: SecurityComponent,
    strategy_revision: dict | None,
    *,
    policy_version: str,
) -> TrustGenerationContext:
    """Construct a detached context from supplied component revisions.

    This validates topology, not health, remediation ownership,
    component trust eligibility, or operational readiness.
    """

    if type(target) is not SecurityComponent:
        raise ValueError(
            "Expected a remediation target component snapshot."
        )

    if type(active) is not SecurityComponent:
        raise ValueError(
            "Expected an active component snapshot."
        )

    target = replace(target)
    active = replace(active)

    ComponentManager._validate_component(target)
    ComponentManager._validate_component(active)

    for component in (target, active):

        _require_canonical_identifier(
            component.component_id,
            "component_id",
        )

        _require_canonical_identifier(
            component.function,
            "function",
        )

        _require_generation(
            component.component_generation,
            "component_generation",
        )

        if type(component.layer_id) is not int:
            raise ValueError("Invalid component layer_id.")

    if target.component_id == active.component_id:
        raise ValueError(
            "Remediation target and active component "
            "must be different."
        )

    if target.role is not ComponentRole.STANDBY:
        raise ValueError(
            "Remediation target must be a standby component."
        )

    if active.role is not ComponentRole.ACTIVE:
        raise ValueError(
            "Paired active component must have the active role."
        )

    _require_canonical_identifier(
        target.standby_for,
        "standby_for",
    )

    if target.standby_for != active.component_id:
        raise ValueError(
            "Remediation target standby relationship mismatch."
        )

    if target.formation is not active.formation:
        raise ValueError("Component formation mismatch.")

    if target.layer_id != active.layer_id:
        raise ValueError("Component layer mismatch.")

    if target.function != active.function:
        raise ValueError("Component function mismatch.")

    if strategy_revision is None:
        raise ValueError("Current strategy revision is missing.")

    if type(strategy_revision) is not dict:
        raise ValueError(
            "Expected a detached strategy revision dictionary."
        )

    revision = EventStore._decode_strategy_revision(
        strategy_revision
    )

    if revision["formation"] != target.formation.value:
        raise ValueError("Strategy revision formation mismatch.")

    if revision["layer_id"] != target.layer_id:
        raise ValueError("Strategy revision layer mismatch.")

    if (
        revision["active_strategy_id"] is None
        or revision["configuration_digest"] is None
    ):
        raise ValueError(
            "Current strategy binding is unknown."
        )

    return TrustGenerationContext(
        component_id=target.component_id,
        active_component_id=active.component_id,
        formation=target.formation.value,
        layer_id=target.layer_id,
        function=target.function,
        component_generation=target.component_generation,
        active_component_generation=active.component_generation,
        strategy_generation=revision["strategy_generation"],
        active_strategy_id=revision["active_strategy_id"],
        strategy_configuration_digest=(
            revision["configuration_digest"]
        ),
        policy_version=policy_version,
    )


def _require_matching_fields(
    actual,
    expected,
    fields: tuple[str, ...],
    subject: str,
) -> None:
    """Compare canonical values without permitting type coercion."""

    for name in fields:

        actual_value = getattr(actual, name)
        expected_value = getattr(expected, name)

        if (
            type(actual_value) is not type(expected_value)
            or actual_value != expected_value
        ):
            raise ValueError(
                f"{subject} {name} mismatch."
            )


def validate_remediation_generation(
    record: RemediationRecord,
    context: TrustGenerationContext,
) -> bool:
    """Validate remediation identity, topology and revision binding."""

    if type(record) is not RemediationRecord:
        raise ValueError("Expected a RemediationRecord.")

    if type(context) is not TrustGenerationContext:
        raise ValueError("Expected a TrustGenerationContext.")

    _require_canonical_identifier(
        record.remediation_id,
        "remediation_id",
    )

    _require_matching_fields(
        record,
        context,
        _OPERATION_BINDING_FIELDS + (
            "formation",
            "layer_id",
            "function",
        ),
        "Remediation",
    )

    return True


def validate_evidence_generation(
    record: RemediationRecord,
    evidence: TrustVerificationResult,
    context: TrustGenerationContext,
    *,
    expected_verification_run_id: str,
    expected_configuration_digest: str,
) -> bool:
    """Validate evidence identity and generation consistency.

    The expected component configuration digest and verification
    run must be supplied by the operational caller.

    Evidence authenticity, outcome, expiration and verification
    completeness are outside this generation-matching contract.
    """

    validate_remediation_generation(record, context)

    if type(evidence) is not TrustVerificationResult:
        raise ValueError("Expected a TrustVerificationResult.")

    _require_canonical_identifier(
        expected_verification_run_id,
        "expected_verification_run_id",
    )

    _require_canonical_digest(
        expected_configuration_digest,
        "expected_configuration_digest",
    )

    _require_matching_fields(
        evidence,
        record,
        ("remediation_id",) + _OPERATION_BINDING_FIELDS,
        "Verification evidence",
    )

    _require_canonical_identifier(
        evidence.verification_run_id,
        "verification_run_id",
    )

    if (
        evidence.verification_run_id
        != expected_verification_run_id
    ):
        raise ValueError(
            "Verification evidence verification_run_id mismatch."
        )

    _require_canonical_digest(
        evidence.configuration_digest,
        "configuration_digest",
    )

    if (
        evidence.configuration_digest
        != expected_configuration_digest
    ):
        raise ValueError(
            "Verification evidence configuration_digest mismatch."
        )

    return True


def validate_approval_generation(
    record: RemediationRecord,
    evidence: TrustVerificationResult,
    approval: ReintegrationApproval,
    context: TrustGenerationContext,
    *,
    expected_verification_run_id: str,
    expected_configuration_digest: str,
) -> bool:
    """Validate approval binding against supplied evidence and context.

    This checks a single supplied verification evidence record.
    It does not establish complete verification-run coverage,
    aggregate evidence integrity, operator authentication,
    approval availability, or reintegration authorization.
    """

    validate_evidence_generation(
        record,
        evidence,
        context,
        expected_verification_run_id=(
            expected_verification_run_id
        ),
        expected_configuration_digest=(
            expected_configuration_digest
        ),
    )

    if type(approval) is not ReintegrationApproval:
        raise ValueError("Expected a ReintegrationApproval.")

    _require_matching_fields(
        approval,
        evidence,
        (
            "remediation_id",
            "verification_run_id",
            "configuration_digest",
        ) + _OPERATION_BINDING_FIELDS,
        "Reintegration approval",
    )

    return True


def require_operational_generation_capacity(
    context: TrustGenerationContext,
) -> bool:
    """Reject exhausted generations in a supplied trust context.

    Historical generation consistency remains independently
    valid at the maximum supported generation.

    This check does not establish context freshness, component
    health, trust restoration authority, or operation ownership.
    Callers must obtain authoritative state and ensure that any
    required resulting generation also remains operationally
    eligible before committing a transition.
    """

    from backend.app.models.acrr_models import MAX_ACRR_GENERATION

    if type(context) is not TrustGenerationContext:
        raise ValueError("Expected a TrustGenerationContext.")

    for field_name in (
        "component_generation",
        "active_component_generation",
        "strategy_generation",
    ):
        generation = getattr(context, field_name)

        _require_generation(
            generation,
            field_name,
        )

        if generation == MAX_ACRR_GENERATION:
            raise PermissionError(
                f"Operational generation exhausted: {field_name}."
            )

    return True
