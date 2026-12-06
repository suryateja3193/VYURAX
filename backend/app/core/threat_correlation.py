"""Bounded, advisory Layer 1 threat correlation.

Correlation does not establish attack success, sensor authenticity,
causality, independent corroboration or operational authority.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import Enum

from backend.app.models.threat_models import (
    ThreatObservation,
    ThreatCategory,
    validate_identifier,
    validate_integer,
    validate_digest,
    normalize_timestamp,
    fingerprint,
)

from backend.app.core.threat_classifier import (
    ThreatClassificationPolicy,
)

from backend.app.core.threat_assessment import (
    ThreatAssessmentPolicy,
    ThreatEvidenceQuality,
    ThreatAssessmentService,
    ThreatSeverity,
    EvidenceConfidence,
    AssessmentState,
)


MAX_CORRELATION_INPUTS = 256
MAX_CORRELATION_WINDOW = timedelta(hours=24)

SEVERITY_ORDER = (
    ThreatSeverity.UNKNOWN,
    ThreatSeverity.INFORMATIONAL,
    ThreatSeverity.LOW,
    ThreatSeverity.MEDIUM,
    ThreatSeverity.HIGH,
    ThreatSeverity.CRITICAL,
)

CONFIDENCE_ORDER = (
    EvidenceConfidence.UNKNOWN,
    EvidenceConfidence.LOW,
    EvidenceConfidence.MEDIUM,
    EvidenceConfidence.HIGH,
)


class CorrelationState(str, Enum):
    BLOCKED = "BLOCKED"
    INDETERMINATE = "INDETERMINATE"
    CORRELATED = "CORRELATED"


class ReviewPriority(str, Enum):
    NONE = "NONE"
    ROUTINE = "ROUTINE"
    STANDARD = "STANDARD"
    HIGH = "HIGH"
    URGENT = "URGENT"


@dataclass(frozen=True, slots=True)
class ThreatCorrelationPolicy:
    policy_id: str
    policy_version: str
    assessment_policy_fingerprint: str
    correlation_window: timedelta

    def __post_init__(self):
        validate_identifier(self.policy_id)
        validate_identifier(self.policy_version)
        validate_digest(self.assessment_policy_fingerprint)

        if (
            type(self.correlation_window) is not timedelta
            or self.correlation_window <= timedelta(0)
            or self.correlation_window > MAX_CORRELATION_WINDOW
        ):
            raise ValueError("Invalid correlation window.")

    def payload(self):
        duration = self.correlation_window

        microseconds = (
            (duration.days * 86400 + duration.seconds)
            * 1000000
            + duration.microseconds
        )

        return {
            "schema_version": 1,
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "assessment_policy_fingerprint":
                self.assessment_policy_fingerprint,
            "correlation_window_microseconds": microseconds,
        }

    @property
    def policy_fingerprint(self):
        return fingerprint(
            b"VYURAX:THREAT:CORRELATION:POLICY:V1",
            self.payload(),
        )


@dataclass(frozen=True, slots=True)
class ThreatCorrelationInput:
    observation: ThreatObservation
    evidence: ThreatEvidenceQuality | None

    def __post_init__(self):
        if type(self.observation) is not ThreatObservation:
            raise ValueError("Invalid correlation observation.")

        if (
            self.evidence is not None
            and type(self.evidence) is not ThreatEvidenceQuality
        ):
            raise ValueError("Invalid correlation evidence.")


@dataclass(frozen=True, slots=True)
class CorrelatedThreatGroup:
    category: ThreatCategory
    source_ip: str | None
    destination_ip: str | None
    protocol: str | None
    observation_ids: tuple[str, ...]
    assessment_ids: tuple[str, ...]
    first_event_at: datetime
    last_event_at: datetime
    severity: ThreatSeverity
    confidence: EvidenceConfidence
    priority: ReviewPriority

    @property
    def unique_observation_count(self):
        return len(self.observation_ids)

    def payload(self):
        return {
            "category": self.category.value,
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "protocol": self.protocol,
            "observation_ids": list(self.observation_ids),
            "assessment_ids": list(self.assessment_ids),
            "first_event_at": self.first_event_at.isoformat(),
            "last_event_at": self.last_event_at.isoformat(),
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "priority": self.priority.value,
        }

    @property
    def group_id(self):
        return fingerprint(
            b"VYURAX:THREAT:CORRELATION:GROUP:V1",
            self.payload(),
        )


@dataclass(frozen=True, slots=True)
class ThreatCorrelationResult:
    component_id: str
    formation: str
    component_generation: int
    policy_fingerprint: str
    classification_policy_fingerprint: str
    assessment_policy_fingerprint: str
    input_fingerprints: tuple[str, ...]
    input_count: int
    unique_observation_count: int
    duplicate_count: int
    groups: tuple[CorrelatedThreatGroup, ...]
    state: CorrelationState
    reasons: tuple[str, ...]
    evaluated_at: datetime

    @property
    def correlation_id(self):
        return fingerprint(
            b"VYURAX:THREAT:CORRELATION:RESULT:V1",
            {
                "component_id": self.component_id,
                "formation": self.formation,
                "component_generation":
                    self.component_generation,
                "policy_fingerprint":
                    self.policy_fingerprint,
                "classification_policy_fingerprint":
                    self.classification_policy_fingerprint,
                "assessment_policy_fingerprint":
                    self.assessment_policy_fingerprint,
                "input_fingerprints":
                    list(self.input_fingerprints),
                "input_count": self.input_count,
                "unique_observation_count":
                    self.unique_observation_count,
                "duplicate_count": self.duplicate_count,
                "groups": [
                    group.payload() for group in self.groups
                ],
                "state": self.state.value,
                "reasons": list(self.reasons),
                "evaluated_at":
                    self.evaluated_at.isoformat(),
            },
        )

    @property
    def compromise_confirmed(self):
        return False

    @property
    def operational_evidence_authenticated(self):
        return False

    @property
    def independent_corroboration_established(self):
        return False

    @property
    def defensive_execution_authorized(self):
        return False

    @property
    def automatic_recovery_authorized(self):
        return False

    @property
    def firewall_modification_authorized(self):
        return False

    @property
    def defensive_rotation_authorized(self):
        return False

    @property
    def remediation_authorized(self):
        return False


def review_priority(severity):
    if type(severity) is not ThreatSeverity:
        raise ValueError("Invalid advisory severity.")

    return {
        ThreatSeverity.UNKNOWN: ReviewPriority.NONE,
        ThreatSeverity.INFORMATIONAL: ReviewPriority.ROUTINE,
        ThreatSeverity.LOW: ReviewPriority.ROUTINE,
        ThreatSeverity.MEDIUM: ReviewPriority.STANDARD,
        ThreatSeverity.HIGH: ReviewPriority.HIGH,
        ThreatSeverity.CRITICAL: ReviewPriority.URGENT,
    }[severity]


def _input_fingerprint(item):
    return fingerprint(
        b"VYURAX:THREAT:CORRELATION:INPUT:V1",
        {
            "observation_id":
                item.observation.observation_id,
            "evidence_id": (
                item.evidence.evidence_id
                if item.evidence is not None
                else None
            ),
        },
    )


class ThreatCorrelationService:
    """Reassess a bounded observation batch before advisory grouping."""

    @staticmethod
    def correlate(
        inputs,
        classification_policy,
        assessment_policy,
        correlation_policy,
        *,
        expected_component_id,
        expected_formation,
        expected_component_generation,
        expected_sensor_id,
        expected_observer_id,
        evaluated_at,
        max_age,
    ):
        if (
            type(inputs) is not tuple
            or len(inputs) > MAX_CORRELATION_INPUTS
        ):
            raise ValueError("Invalid correlation inventory.")

        for item in inputs:
            if type(item) is not ThreatCorrelationInput:
                raise ValueError("Invalid correlation input.")

        for item, expected in (
            (
                classification_policy,
                ThreatClassificationPolicy,
            ),
            (
                assessment_policy,
                ThreatAssessmentPolicy,
            ),
            (
                correlation_policy,
                ThreatCorrelationPolicy,
            ),
        ):
            if type(item) is not expected:
                raise ValueError("Invalid correlation policy.")

        for value in (
            expected_component_id,
            expected_sensor_id,
            expected_observer_id,
        ):
            validate_identifier(value)

        if (
            type(expected_formation) is not str
            or expected_formation not in (
                "primary", "secondary"
            )
        ):
            raise ValueError("Invalid formation.")

        validate_integer(
            expected_component_generation,
            0,
            2**63 - 1,
        )

        evaluated_at = normalize_timestamp(evaluated_at)

        if (
            type(max_age) is not timedelta
            or max_age <= timedelta(0)
        ):
            raise ValueError("Positive freshness threshold required.")

        blocked = []
        unknown = []
        groups = []
        duplicates = 0

        if (
            correlation_policy.assessment_policy_fingerprint
            != assessment_policy.policy_fingerprint
        ):
            blocked.append("ASSESSMENT_POLICY_MISMATCH")

        if (
            assessment_policy.classification_policy_fingerprint
            != classification_policy.policy_fingerprint
        ):
            blocked.append("CLASSIFICATION_POLICY_MISMATCH")

        ordered = sorted(
            inputs,
            key=lambda item: (
                item.observation.record_digest,
                _input_fingerprint(item),
            ),
        )

        input_ids = tuple(sorted(
            _input_fingerprint(item)
            for item in ordered
        ))

        unique = {}

        for item in ordered:
            observation = item.observation
            record_key = observation.record_digest
            input_id = _input_fingerprint(item)

            if record_key in unique:
                previous_id, _ = unique[record_key]

                if input_id != previous_id:
                    blocked.append(
                        "CONFLICTING_RECORD_REPRESENTATION:"
                        + record_key
                    )

                else:
                    duplicates += 1

                continue

            unique[record_key] = (input_id, item)

        if not unique:
            unknown.append("NO_THREAT_OBSERVATIONS")

        assessed = []

        for _, item in unique.values():
            observation = item.observation

            result = ThreatAssessmentService.assess(
                observation,
                classification_policy,
                assessment_policy,
                item.evidence,
                expected_component_id=expected_component_id,
                expected_formation=expected_formation,
                expected_component_generation=
                    expected_component_generation,
                expected_sensor_id=expected_sensor_id,
                expected_observer_id=expected_observer_id,
                evaluated_at=evaluated_at,
                max_age=max_age,
            )

            if (
                observation.event_at <= evaluated_at
                and evaluated_at - observation.event_at
                > correlation_policy.correlation_window
            ):
                blocked.append(
                    "OUTSIDE_CORRELATION_WINDOW:"
                    + observation.observation_id
                )

            if result.state is AssessmentState.BLOCKED:
                blocked.append(
                    "THREAT_ASSESSMENT_BLOCKED:"
                    + observation.observation_id
                )

            elif result.state is AssessmentState.INDETERMINATE:
                unknown.append(
                    "THREAT_ASSESSMENT_INDETERMINATE:"
                    + observation.observation_id
                )

            else:
                assessed.append((observation, result))

        # Never publish actionable-looking partial groups from
        # a blocked or indeterminate correlation batch.
        if not blocked and not unknown:
            inventory = {}

            for observation, assessment in assessed:
                protocol = (
                    observation.protocol.value
                    if observation.protocol is not None
                    else None
                )

                # Missing endpoint or protocol information must
                # not cause unrelated observations to merge.
                if (
                    observation.source_ip is None
                    or observation.destination_ip is None
                    or protocol is None
                    or protocol == "OTHER"
                ):
                    discriminator = observation.observation_id

                else:
                    discriminator = ""

                key = (
                    assessment.category.value,
                    observation.source_ip or "",
                    observation.destination_ip or "",
                    protocol or "",
                    discriminator,
                )

                inventory.setdefault(
                    key, []
                ).append((observation, assessment))

            for key in sorted(inventory):
                items = sorted(
                    inventory[key],
                    key=lambda pair: (
                        pair[0].event_at,
                        pair[0].observation_id,
                    ),
                )

                first, first_assessment = items[0]

                severity = max(
                    (
                        assessment.severity
                        for _, assessment in items
                    ),
                    key=SEVERITY_ORDER.index,
                )

                # Repetition does not increase confidence.
                # Retain the lowest member confidence.
                confidence = min(
                    (
                        assessment.confidence
                        for _, assessment in items
                    ),
                    key=CONFIDENCE_ORDER.index,
                )

                groups.append(CorrelatedThreatGroup(
                    category=first_assessment.category,
                    source_ip=first.source_ip,
                    destination_ip=first.destination_ip,
                    protocol=(
                        first.protocol.value
                        if first.protocol is not None
                        else None
                    ),
                    observation_ids=tuple(
                        observation.observation_id
                        for observation, _ in items
                    ),
                    assessment_ids=tuple(
                        assessment.assessment_id
                        for _, assessment in items
                    ),
                    first_event_at=items[0][0].event_at,
                    last_event_at=items[-1][0].event_at,
                    severity=severity,
                    confidence=confidence,
                    priority=review_priority(severity),
                ))

        if blocked:
            state = CorrelationState.BLOCKED

        elif unknown:
            state = CorrelationState.INDETERMINATE

        else:
            state = CorrelationState.CORRELATED

        reasons = tuple(sorted(set(blocked + unknown)))

        return ThreatCorrelationResult(
            component_id=expected_component_id,
            formation=expected_formation,
            component_generation=
                expected_component_generation,
            policy_fingerprint=
                correlation_policy.policy_fingerprint,
            classification_policy_fingerprint=
                classification_policy.policy_fingerprint,
            assessment_policy_fingerprint=
                assessment_policy.policy_fingerprint,
            input_fingerprints=input_ids,
            input_count=len(inputs),
            unique_observation_count=len(unique),
            duplicate_count=duplicates,
            groups=tuple(groups),
            state=state,
            reasons=reasons,
            evaluated_at=evaluated_at,
        )
