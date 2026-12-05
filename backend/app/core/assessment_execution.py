"""Controlled synthetic assessment evaluation for VYURAX ACRR.

This module evaluates explicitly supplied laboratory observations
against immutable assessment policies.

It does not collect live evidence, inspect credentials, execute
host commands, authenticate observation provenance, authenticate
verifier credentials, create operational verification attestations,
modify lifecycle state, or restore component trust.

A laboratory PASSED result establishes reference-comparison
behavior only. It is not evidence of actual security readiness.
"""

import hashlib
import json

from dataclasses import dataclass, replace
from datetime import datetime, timezone

from backend.app.core.assessment_policy import (
    LaboratoryAssessmentContext,
    LaboratoryAssessmentPolicy,
    LaboratoryAssessmentScope,
    authorize_laboratory_assessment_scope,
    validate_assessment_context,
)

from backend.app.core.quarantine_policy import (
    IsolationMode,
)

from backend.app.models.acrr_models import (
    VerificationOutcome,
    VerificationType,
)


OBSERVATION_DOMAIN = (
    b"VYURAX:LAB:ASSESSMENT:OBSERVATION:V1\x00"
)

RESULT_DOMAIN = (
    b"VYURAX:LAB:ASSESSMENT:RESULT:V1\x00"
)

REFERENCE_DOMAIN = (
    b"VYURAX:LAB:ASSESSMENT:REFERENCES:V1\x00"
)

MAX_FINDINGS = 512

DIGEST_CATEGORIES = frozenset({
    VerificationType.CONFIGURATION_INTEGRITY,
    VerificationType.SOFTWARE_INTEGRITY,
})


def _identifier(value, name):

    if (
        type(value) is not str
        or not value
        or value != value.strip()
        or "\x00" in value
        or len(value) > 256
    ):
        raise ValueError(
            f"Invalid canonical identifier: {name}."
        )

    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(
            f"Invalid UTF-8 identifier: {name}."
        ) from exc

    return value


def _digest(value, name):

    if (
        type(value) is not str
        or len(value) != 64
        or any(
            character not in "0123456789abcdef"
            for character in value
        )
    ):
        raise ValueError(
            f"Invalid SHA-256 digest: {name}."
        )

    return value


def _timestamp(value):

    if (
        type(value) is not datetime
        or value.tzinfo is not timezone.utc
    ):
        raise ValueError(
            "Exact UTC datetime required."
        )

    return value.isoformat(
        timespec="microseconds"
    )


def _hash(domain, payload):

    return hashlib.sha256(
        domain
        + json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    ).hexdigest()


def _measurement(value, category):

    if value is None:
        return

    if category in DIGEST_CATEGORIES:

        _digest(value, "measurement_digest")

    elif type(value) is not bool:

        raise ValueError(
            "Exact boolean or unknown measurement required."
        )


def _allowed_properties(category):

    if category in DIGEST_CATEGORIES:

        return frozenset({"content_digest"})

    if category is VerificationType.CREDENTIAL_SECURITY:

        return frozenset({
            "rotation_verified",
            "previous_credential_revoked",
        })

    if category is VerificationType.ISOLATION_VERIFICATION:

        return frozenset({"restriction_satisfied"})

    return frozenset({"check_passed"})


@dataclass(frozen=True, slots=True)
class AssessmentFinding:
    """One explicitly supplied synthetic measurement."""

    reference_id: str
    property_name: str
    value: str | bool | None

    def __post_init__(self):

        _identifier(
            self.reference_id,
            "reference_id",
        )

        _identifier(
            self.property_name,
            "property_name",
        )

        if self.value is not None:

            if type(self.value) is str:

                _digest(
                    self.value,
                    "finding digest",
                )

            elif type(self.value) is not bool:

                raise ValueError(
                    "Unsupported finding value."
                )

    @property
    def key(self):

        return (
            self.reference_id,
            self.property_name,
        )

    def payload(self):

        return {
            "reference_id": self.reference_id,
            "property_name": self.property_name,
            "value": self.value,
        }


def _findings(values, category):

    if (
        type(values) is not tuple
        or len(values) > MAX_FINDINGS
    ):
        raise ValueError(
            "Bounded immutable findings required."
        )

    result = {}

    allowed = _allowed_properties(category)

    for item in values:

        if type(item) is not AssessmentFinding:
            raise ValueError(
                "Invalid assessment finding."
            )

        item = replace(item)

        if item.property_name not in allowed:
            raise ValueError(
                "Finding property outside category scope."
            )

        _measurement(
            item.value,
            category,
        )

        if item.key in result:
            raise ValueError(
                "Duplicate assessment finding."
            )

        result[item.key] = item

    return tuple(
        result[key]
        for key in sorted(result)
    )


@dataclass(frozen=True, slots=True)
class LaboratoryAssessmentObservation:
    """Synthetic observations bound to one laboratory scope."""

    assessment_id: str
    scope_id: str
    policy_digest: str

    resource_id: str
    verifier_id: str

    category: VerificationType

    findings: tuple[AssessmentFinding, ...]

    observed_at: datetime

    mode: IsolationMode = IsolationMode.SIMULATION

    def __post_init__(self):

        for name in (
            "assessment_id",
            "scope_id",
            "policy_digest",
        ):
            _digest(
                getattr(self, name),
                name,
            )

        _identifier(
            self.resource_id,
            "resource_id",
        )

        _identifier(
            self.verifier_id,
            "verifier_id",
        )

        if type(self.category) is not VerificationType:
            raise ValueError(
                "Invalid assessment category."
            )

        object.__setattr__(
            self,
            "findings",
            _findings(
                self.findings,
                self.category,
            ),
        )

        _timestamp(self.observed_at)

        if self.mode is not IsolationMode.SIMULATION:
            raise PermissionError(
                "Operational observations are unsupported."
            )

    @property
    def observation_id(self):

        return _hash(
            OBSERVATION_DOMAIN,
            {
                "assessment_id": self.assessment_id,
                "scope_id": self.scope_id,
                "policy_digest": self.policy_digest,
                "resource_id": self.resource_id,
                "verifier_id": self.verifier_id,
                "category": self.category.value,
                "findings": [
                    item.payload()
                    for item in self.findings
                ],
                "observed_at": _timestamp(
                    self.observed_at
                ),
                "mode": self.mode.value,
                "classification": "LABORATORY_ONLY",
            },
        )


def expected_assessment_findings(policy, category):
    """Derive exact reference criteria from the trusted policy."""

    if type(policy) is not LaboratoryAssessmentPolicy:
        raise ValueError(
            "Expected laboratory assessment policy."
        )

    policy = replace(policy)

    if not policy.enabled:
        raise PermissionError(
            "Assessment policy disabled."
        )

    if (
        type(category) is not VerificationType
        or category not in policy.required_categories
    ):
        raise PermissionError(
            "Assessment category unauthorized."
        )

    if category is VerificationType.CONFIGURATION_INTEGRITY:

        findings = (
            AssessmentFinding(
                policy.target.resource_id,
                "content_digest",
                policy.binding.configuration_digest,
            ),
        )

    elif category is VerificationType.SOFTWARE_INTEGRITY:

        findings = tuple(
            AssessmentFinding(
                item.software_id,
                "content_digest",
                item.content_digest,
            )
            for item in policy.software_references
        )

    elif category is VerificationType.CREDENTIAL_SECURITY:

        findings = tuple(
            AssessmentFinding(
                identity,
                property_name,
                True,
            )
            for identity in sorted(
                policy.required_credential_ids
            )
            for property_name in (
                "rotation_verified",
                "previous_credential_revoked",
            )
        )

    elif category is VerificationType.ISOLATION_VERIFICATION:

        findings = tuple(
            AssessmentFinding(
                restriction.value,
                "restriction_satisfied",
                True,
            )
            for restriction in policy.required_isolation
        )

    elif category is VerificationType.FUNCTIONAL_HEALTH:

        findings = tuple(
            AssessmentFinding(
                identity,
                "check_passed",
                True,
            )
            for identity in policy.required_health_checks
        )

    elif category is VerificationType.SECURITY_ASSESSMENT:

        findings = tuple(
            AssessmentFinding(
                identity,
                "check_passed",
                True,
            )
            for identity in policy.required_security_checks
        )

    else:

        raise PermissionError(
            "Unsupported assessment category."
        )

    result = _findings(
        findings,
        category,
    )

    if not result:
        raise RuntimeError(
            "Assessment reference inventory is empty."
        )

    return result


def _key_inventory(values, name):

    if (
        type(values) is not tuple
        or len(values) > MAX_FINDINGS
    ):
        raise ValueError(
            f"Invalid immutable inventory: {name}."
        )

    result = set()

    for key in values:

        if type(key) is not tuple or len(key) != 2:

            raise ValueError(
                f"Invalid assessment key: {name}."
            )

        _identifier(
            key[0],
            "reference_id",
        )

        _identifier(
            key[1],
            "property_name",
        )

        if key in result:

            raise ValueError(
                f"Duplicate assessment key: {name}."
            )

        result.add(key)

    return tuple(sorted(result))


def _outcome(missing, unknown, mismatched, unexpected):

    if mismatched or unexpected:

        return VerificationOutcome.FAILED

    if missing or unknown:

        return VerificationOutcome.INCONCLUSIVE

    return VerificationOutcome.PASSED


@dataclass(frozen=True, slots=True)
class LaboratoryAssessmentResult:
    """A domain-separated synthetic result, not a trust attestation."""

    assessment_id: str
    scope_id: str
    policy_digest: str

    observation_id: str
    reference_digest: str

    resource_id: str
    verifier_id: str
    principal_id: str

    category: VerificationType
    outcome: VerificationOutcome

    missing: tuple[tuple[str, str], ...]
    unknown: tuple[tuple[str, str], ...]
    mismatched: tuple[tuple[str, str], ...]
    unexpected: tuple[tuple[str, str], ...]

    observed_at: datetime
    evaluated_at: datetime
    expires_at: datetime

    mode: IsolationMode = IsolationMode.SIMULATION

    def __post_init__(self):

        for name in (
            "assessment_id",
            "scope_id",
            "policy_digest",
            "observation_id",
            "reference_digest",
        ):
            _digest(
                getattr(self, name),
                name,
            )

        for name in (
            "resource_id",
            "verifier_id",
            "principal_id",
        ):
            _identifier(
                getattr(self, name),
                name,
            )

        if type(self.category) is not VerificationType:
            raise ValueError(
                "Invalid result category."
            )

        if type(self.outcome) is not VerificationOutcome:
            raise ValueError(
                "Invalid assessment outcome."
            )

        seen = set()

        for name in (
            "missing",
            "unknown",
            "mismatched",
            "unexpected",
        ):

            keys = _key_inventory(
                getattr(self, name),
                name,
            )

            if seen.intersection(keys):
                raise ValueError(
                    "Overlapping assessment findings."
                )

            seen.update(keys)

            object.__setattr__(
                self,
                name,
                keys,
            )

        if self.outcome is not _outcome(
            self.missing,
            self.unknown,
            self.mismatched,
            self.unexpected,
        ):
            raise ValueError(
                "Assessment outcome and findings disagree."
            )

        for value in (
            self.observed_at,
            self.evaluated_at,
            self.expires_at,
        ):
            _timestamp(value)

        if not (
            self.observed_at
            <= self.evaluated_at
            < self.expires_at
        ):
            raise ValueError(
                "Invalid assessment result chronology."
            )

        if self.mode is not IsolationMode.SIMULATION:
            raise PermissionError(
                "Operational assessment results are unsupported."
            )

    @property
    def result_id(self):

        return _hash(
            RESULT_DOMAIN,
            {
                "assessment_id": self.assessment_id,
                "scope_id": self.scope_id,
                "policy_digest": self.policy_digest,
                "observation_id": self.observation_id,
                "reference_digest": self.reference_digest,
                "resource_id": self.resource_id,
                "verifier_id": self.verifier_id,
                "principal_id": self.principal_id,
                "category": self.category.value,
                "outcome": self.outcome.value,
                "missing": self.missing,
                "unknown": self.unknown,
                "mismatched": self.mismatched,
                "unexpected": self.unexpected,
                "observed_at": _timestamp(
                    self.observed_at
                ),
                "evaluated_at": _timestamp(
                    self.evaluated_at
                ),
                "expires_at": _timestamp(
                    self.expires_at
                ),
                "mode": self.mode.value,
                "classification": "LABORATORY_ONLY",
            },
        )


def evaluate_laboratory_assessment(
    assessment,
    scope,
    observation,
    *,
    policy,
    record,
    context,
    remediation_plan,
    remediation_observation,
    verifier,
    lifecycle_sequence,
    assessment_time,
):
    """Evaluate one category without changing operational state.

    Trusted current policy, verifier provisioning, observations,
    remediation snapshots and assessment time are caller inputs.

    This is a deterministic evaluator, not an authenticated
    sensor, signer, durable evidence writer or host executor.
    """

    if type(assessment) is not LaboratoryAssessmentContext:
        raise ValueError(
            "Expected laboratory assessment context."
        )

    if type(scope) is not LaboratoryAssessmentScope:
        raise ValueError(
            "Expected laboratory assessment scope."
        )

    if type(observation) is not LaboratoryAssessmentObservation:
        raise ValueError(
            "Expected laboratory assessment observation."
        )

    assessment = replace(assessment)
    scope = replace(scope)
    observation = replace(observation)

    _timestamp(assessment_time)

    validated = validate_assessment_context(
        assessment,
        policy,
        record,
        context,
        remediation_plan,
        remediation_observation,
        lifecycle_sequence=lifecycle_sequence,
        assessment_time=assessment_time,
    )

    expected_scope = authorize_laboratory_assessment_scope(
        validated,
        policy,
        verifier,
        category=scope.category,
        assessment_time=scope.authorized_at,
    )

    if scope != expected_scope:
        raise PermissionError(
            "Assessment scope substitution detected."
        )

    # Recheck the declared authority at the evaluation time.
    # Cryptographic authentication remains external.

    authorize_laboratory_assessment_scope(
        validated,
        policy,
        verifier,
        category=scope.category,
        assessment_time=assessment_time,
    )

    if (
        observation.assessment_id
        != validated.assessment_id
        or observation.scope_id != scope.scope_id
        or observation.policy_digest
        != validated.policy_digest
        or observation.resource_id
        != validated.resource_id
        or observation.verifier_id
        != scope.verifier_id
        or observation.category is not scope.category
    ):
        raise PermissionError(
            "Assessment observation binding mismatch."
        )

    if not (
        scope.authorized_at
        <= observation.observed_at
        <= assessment_time
        < scope.expires_at
    ):
        raise PermissionError(
            "Assessment observation outside authorized interval."
        )

    references = expected_assessment_findings(
        policy,
        scope.category,
    )

    expected = {
        item.key: item.value
        for item in references
    }

    observed = {
        item.key: item.value
        for item in observation.findings
    }

    missing = tuple(
        sorted(
            expected.keys() - observed.keys()
        )
    )

    unexpected = tuple(
        sorted(
            observed.keys() - expected.keys()
        )
    )

    unknown = tuple(
        sorted(
            key
            for key in expected.keys() & observed.keys()
            if observed[key] is None
        )
    )

    mismatched = tuple(
        sorted(
            key
            for key in expected.keys() & observed.keys()
            if observed[key] is not None
            and observed[key] != expected[key]
        )
    )

    outcome = _outcome(
        missing,
        unknown,
        mismatched,
        unexpected,
    )

    return LaboratoryAssessmentResult(
        assessment_id=validated.assessment_id,
        scope_id=scope.scope_id,
        policy_digest=validated.policy_digest,
        observation_id=observation.observation_id,
        reference_digest=_hash(
            REFERENCE_DOMAIN,
            {
                "category": scope.category.value,
                "references": [
                    item.payload()
                    for item in references
                ],
            },
        ),
        resource_id=validated.resource_id,
        verifier_id=scope.verifier_id,
        principal_id=scope.principal_id,
        category=scope.category,
        outcome=outcome,
        missing=missing,
        unknown=unknown,
        mismatched=mismatched,
        unexpected=unexpected,
        observed_at=observation.observed_at,
        evaluated_at=assessment_time,
        expires_at=scope.expires_at,
    )


def validate_laboratory_assessment_result(
    result,
    assessment,
    scope,
    observation,
    **arguments,
):
    """Recompute a result using the original evaluation time.

    The caller supplies a current assessment_time, which must
    still fall within the valid assessment interval.
    """

    if type(result) is not LaboratoryAssessmentResult:
        raise ValueError(
            "Expected laboratory assessment result."
        )

    result = replace(result)

    current_time = arguments["assessment_time"]

    _timestamp(current_time)

    if not (
        result.evaluated_at
        <= current_time
        < result.expires_at
    ):
        raise PermissionError(
            "Assessment result is not current."
        )

    # Revalidate current context and authority first.

    evaluate_laboratory_assessment(
        assessment,
        scope,
        observation,
        **arguments,
    )

    historical_arguments = dict(
        arguments,
        assessment_time=result.evaluated_at,
    )

    expected = evaluate_laboratory_assessment(
        assessment,
        scope,
        observation,
        **historical_arguments,
    )

    if result != expected:

        raise PermissionError(
            "Assessment result substitution detected."
        )

    return expected


def authorize_operational_assessment_result(result):
    """Never treat a synthetic result as operational authorization."""

    if type(result) is not LaboratoryAssessmentResult:
        raise ValueError(
            "Expected laboratory assessment result."
        )

    replace(result)

    raise PermissionError(
        "Laboratory assessment result cannot authorize operational verification."
    )
