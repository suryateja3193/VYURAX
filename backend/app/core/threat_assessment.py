"""Advisory threat severity and evidence-consistency assessment."""

from dataclasses import dataclass
from datetime import datetime
from enum import Enum

from backend.app.models.threat_models import (
    ThreatCategory,
    ThreatObservation,
    validate_identifier,
    validate_digest,
    normalize_timestamp,
    fingerprint,
)

from backend.app.core.threat_classifier import (
    ClassificationState,
    ThreatClassifier,
    ThreatClassificationPolicy,
)


class ThreatSeverity(str, Enum):
    UNKNOWN = "UNKNOWN"
    INFORMATIONAL = "INFORMATIONAL"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class EvidenceConfidence(str, Enum):
    UNKNOWN = "UNKNOWN"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class AssessmentState(str, Enum):
    BLOCKED = "BLOCKED"
    INDETERMINATE = "INDETERMINATE"
    ASSESSED = "ASSESSED"


EVIDENCE_CHECKS = (
    "record_integrity_consistent",
    "sensor_identity_consistent",
    "signature_metadata_consistent",
    "independent_corroboration_reported",
)


@dataclass(frozen=True, slots=True)
class SeverityRule:
    category: ThreatCategory
    severity: ThreatSeverity

    def __post_init__(self):
        if (
            type(self.category) is not ThreatCategory
            or self.category is ThreatCategory.UNKNOWN
        ):
            raise ValueError("Invalid severity category.")

        if (
            type(self.severity) is not ThreatSeverity
            or self.severity is ThreatSeverity.UNKNOWN
        ):
            raise ValueError("Invalid severity level.")

    def payload(self):
        return {
            "category": self.category.value,
            "severity": self.severity.value,
        }


@dataclass(frozen=True, slots=True)
class ThreatAssessmentPolicy:
    policy_id: str
    policy_version: str
    classification_policy_fingerprint: str
    severity_rules: tuple[SeverityRule, ...]

    def __post_init__(self):
        validate_identifier(self.policy_id)
        validate_identifier(self.policy_version)
        validate_digest(
            self.classification_policy_fingerprint
        )

        if (
            type(self.severity_rules) is not tuple
            or len(self.severity_rules) > len(ThreatCategory) - 1
        ):
            raise ValueError("Invalid severity rule inventory.")

        categories = set()

        for rule in self.severity_rules:
            if type(rule) is not SeverityRule:
                raise ValueError("Invalid severity rule.")

            if rule.category in categories:
                raise ValueError("Duplicate severity category.")

            categories.add(rule.category)

        object.__setattr__(
            self,
            "severity_rules",
            tuple(sorted(
                self.severity_rules,
                key=lambda rule: rule.category.value,
            )),
        )

    def payload(self):
        return {
            "schema_version": 1,
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "classification_policy_fingerprint":
                self.classification_policy_fingerprint,
            "severity_rules": [
                rule.payload()
                for rule in self.severity_rules
            ],
        }

    @property
    def policy_fingerprint(self):
        return fingerprint(
            b"VYURAX:THREAT:ASSESSMENT:POLICY:V1",
            self.payload(),
        )


@dataclass(frozen=True, slots=True)
class ThreatEvidenceQuality:
    """Supplied evidence-quality measurements, not attestations."""

    observation_id: str
    component_id: str
    observer_id: str
    observed_at: datetime

    record_integrity_consistent: bool | None = None
    sensor_identity_consistent: bool | None = None
    signature_metadata_consistent: bool | None = None
    independent_corroboration_reported: bool | None = None

    def __post_init__(self):
        validate_digest(self.observation_id)
        validate_identifier(self.component_id)
        validate_identifier(self.observer_id)

        object.__setattr__(
            self,
            "observed_at",
            normalize_timestamp(self.observed_at),
        )

        for field in EVIDENCE_CHECKS:
            value = getattr(self, field)

            if value is not None and type(value) is not bool:
                raise ValueError("Invalid evidence measurement.")

    def payload(self):
        return {
            "schema_version": 1,
            "observation_id": self.observation_id,
            "component_id": self.component_id,
            "observer_id": self.observer_id,
            "observed_at": self.observed_at.isoformat(),
            **{
                name: getattr(self, name)
                for name in EVIDENCE_CHECKS
            },
        }

    @property
    def evidence_id(self):
        return fingerprint(
            b"VYURAX:THREAT:EVIDENCE:QUALITY:V1",
            self.payload(),
        )


@dataclass(frozen=True, slots=True)
class ThreatAssessment:
    observation_id: str
    classification_id: str
    policy_fingerprint: str
    evidence_id: str | None
    component_id: str
    component_generation: int
    category: ThreatCategory
    severity: ThreatSeverity
    confidence: EvidenceConfidence
    state: AssessmentState
    reasons: tuple[str, ...]
    evaluated_at: datetime

    @property
    def assessment_id(self):
        return fingerprint(
            b"VYURAX:THREAT:ASSESSMENT:RESULT:V1",
            {
                "observation_id": self.observation_id,
                "classification_id": self.classification_id,
                "policy_fingerprint": self.policy_fingerprint,
                "evidence_id": self.evidence_id,
                "component_id": self.component_id,
                "component_generation":
                    self.component_generation,
                "category": self.category.value,
                "severity": self.severity.value,
                "confidence": self.confidence.value,
                "state": self.state.value,
                "reasons": list(self.reasons),
                "evaluated_at":
                    self.evaluated_at.isoformat(),
            },
        )

    @property
    def operational_evidence_authenticated(self):
        return False

    @property
    def corroboration_independently_verified(self):
        return False

    @property
    def compromise_confirmed(self):
        return False

    @property
    def defensive_execution_authorized(self):
        return False

    @property
    def automatic_recovery_authorized(self):
        return False


class ThreatAssessmentService:
    """Recompute classification and assess supplied evidence quality.

    Severity is assigned by explicit policy. Confidence is ordinal
    evidence consistency, not attack probability or authentication.
    """

    @staticmethod
    def assess(
        observation,
        classification_policy,
        assessment_policy,
        evidence,
        *,
        expected_component_id,
        expected_formation,
        expected_component_generation,
        expected_sensor_id,
        expected_observer_id,
        evaluated_at,
        max_age,
    ):
        if type(observation) is not ThreatObservation:
            raise ValueError("Invalid threat observation.")

        if (
            type(classification_policy)
            is not ThreatClassificationPolicy
        ):
            raise ValueError("Invalid classification policy.")

        if type(assessment_policy) is not ThreatAssessmentPolicy:
            raise ValueError("Invalid assessment policy.")

        if (
            evidence is not None
            and type(evidence) is not ThreatEvidenceQuality
        ):
            raise ValueError("Invalid evidence quality input.")

        evaluated_at = normalize_timestamp(evaluated_at)

        classification = ThreatClassifier.classify(
            observation,
            classification_policy,
            expected_component_id=expected_component_id,
            expected_formation=expected_formation,
            expected_component_generation=
                expected_component_generation,
            expected_sensor_id=expected_sensor_id,
            expected_observer_id=expected_observer_id,
            evaluated_at=evaluated_at,
            max_age=max_age,
        )

        blocked = []
        unknown = []
        reasons = []

        severity = ThreatSeverity.UNKNOWN
        confidence = EvidenceConfidence.UNKNOWN

        if (
            assessment_policy.classification_policy_fingerprint
            != classification_policy.policy_fingerprint
        ):
            blocked.append("CLASSIFICATION_POLICY_MISMATCH")

        if classification.state is ClassificationState.BLOCKED:
            blocked.extend(
                f"CLASSIFICATION_{reason}"
                for reason in classification.reasons
            )

        elif classification.state is not ClassificationState.CLASSIFIED:
            unknown.append("THREAT_NOT_CLASSIFIED")

        if evidence is None:
            unknown.append("EVIDENCE_QUALITY_MISSING")

        else:
            for label, actual, expected in (
                (
                    "OBSERVATION",
                    evidence.observation_id,
                    observation.observation_id,
                ),
                (
                    "COMPONENT",
                    evidence.component_id,
                    observation.component_id,
                ),
                (
                    "OBSERVER",
                    evidence.observer_id,
                    observation.observer_id,
                ),
            ):
                if actual != expected:
                    blocked.append(
                        f"EVIDENCE_{label}_MISMATCH"
                    )

            if evidence.observed_at < observation.observed_at:
                blocked.append("EVIDENCE_PRECEDES_OBSERVATION")

            if evidence.observed_at > evaluated_at:
                blocked.append("FUTURE_EVIDENCE")

            elif evaluated_at - evidence.observed_at > max_age:
                blocked.append("STALE_EVIDENCE")

        if not blocked:
            if classification.state is ClassificationState.CLASSIFIED:
                matching_rule = next(
                    (
                        rule
                        for rule in assessment_policy.severity_rules
                        if rule.category is classification.category
                    ),
                    None,
                )

                if matching_rule is None:
                    unknown.append("SEVERITY_RULE_MISSING")

                else:
                    severity = matching_rule.severity
                    reasons.append("EXPLICIT_SEVERITY_RULE")

            if evidence is not None:
                mandatory = (
                    evidence.record_integrity_consistent,
                    evidence.sensor_identity_consistent,
                    evidence.signature_metadata_consistent,
                )

                for field in EVIDENCE_CHECKS[:3]:
                    value = getattr(evidence, field)

                    if value is False:
                        blocked.append(
                            f"{field.upper()}_FAILED"
                        )

                    elif value is None:
                        unknown.append(
                            f"{field.upper()}_UNKNOWN"
                        )

                if False not in mandatory and None not in mandatory:
                    if evidence.independent_corroboration_reported is True:
                        confidence = EvidenceConfidence.HIGH
                        reasons.append(
                            "CORROBORATION_REPORTED_NOT_AUTHENTICATED"
                        )

                    elif evidence.independent_corroboration_reported is False:
                        confidence = EvidenceConfidence.LOW
                        reasons.append(
                            "CORROBORATION_NOT_REPORTED"
                        )

                    else:
                        confidence = EvidenceConfidence.MEDIUM
                        reasons.append(
                            "CORROBORATION_STATUS_UNKNOWN"
                        )

        if blocked:
            state = AssessmentState.BLOCKED
            severity = ThreatSeverity.UNKNOWN
            confidence = EvidenceConfidence.UNKNOWN
            category = ThreatCategory.UNKNOWN

        elif unknown:
            state = AssessmentState.INDETERMINATE
            category = classification.category

            if classification.state is not ClassificationState.CLASSIFIED:
                confidence = EvidenceConfidence.UNKNOWN

        else:
            state = AssessmentState.ASSESSED
            category = classification.category

        return ThreatAssessment(
            observation_id=observation.observation_id,
            classification_id=classification.classification_id,
            policy_fingerprint=
                assessment_policy.policy_fingerprint,
            evidence_id=(
                evidence.evidence_id
                if evidence is not None
                else None
            ),
            component_id=observation.component_id,
            component_generation=
                observation.component_generation,
            category=category,
            severity=severity,
            confidence=confidence,
            state=state,
            reasons=tuple(blocked + unknown + reasons),
            evaluated_at=evaluated_at,
        )
