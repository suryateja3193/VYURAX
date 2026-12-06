"""Deterministic, non-executing threat classification."""

from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import Enum

from backend.app.models.threat_models import (
    ThreatObservation,
    ThreatCategory,
    SignatureIdentity,
    validate_identifier,
    validate_integer,
    normalize_timestamp,
    fingerprint,
)


MAX_POLICY_RULES = 4096


class ClassificationState(str, Enum):
    BLOCKED = "BLOCKED"
    INDETERMINATE = "INDETERMINATE"
    UNCLASSIFIED = "UNCLASSIFIED"
    CLASSIFIED = "CLASSIFIED"


@dataclass(frozen=True, slots=True)
class ThreatClassificationRule:
    signature: SignatureIdentity
    category: ThreatCategory

    def __post_init__(self):
        if type(self.signature) is not SignatureIdentity:
            raise ValueError("Invalid rule signature.")

        if (
            type(self.category) is not ThreatCategory
            or self.category is ThreatCategory.UNKNOWN
        ):
            raise ValueError("Invalid classification category.")

    def payload(self):
        return {
            "signature": self.signature.payload(),
            "category": self.category.value,
        }


@dataclass(frozen=True, slots=True)
class ThreatClassificationPolicy:
    policy_id: str
    policy_version: str
    rules: tuple[ThreatClassificationRule, ...]

    def __post_init__(self):
        validate_identifier(self.policy_id)
        validate_identifier(self.policy_version)

        if (
            type(self.rules) is not tuple
            or len(self.rules) > MAX_POLICY_RULES
        ):
            raise ValueError("Invalid classification rule inventory.")

        identities = set()

        for rule in self.rules:
            if type(rule) is not ThreatClassificationRule:
                raise ValueError("Invalid classification rule.")

            if rule.signature in identities:
                raise ValueError("Duplicate signature rule.")

            identities.add(rule.signature)

        object.__setattr__(
            self,
            "rules",
            tuple(sorted(
                self.rules,
                key=lambda item: item.signature,
            )),
        )

    def payload(self):
        return {
            "schema_version": 1,
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "rules": [
                rule.payload() for rule in self.rules
            ],
        }

    @property
    def policy_fingerprint(self):
        return fingerprint(
            b"VYURAX:THREAT:CLASSIFICATION:POLICY:V1",
            self.payload(),
        )


@dataclass(frozen=True, slots=True)
class ThreatClassification:
    observation_id: str
    policy_fingerprint: str
    component_id: str
    component_generation: int
    state: ClassificationState
    category: ThreatCategory
    reasons: tuple[str, ...]
    evaluated_at: datetime

    @property
    def classification_id(self):
        return fingerprint(
            b"VYURAX:THREAT:CLASSIFICATION:RESULT:V1",
            {
                "observation_id": self.observation_id,
                "policy_fingerprint": self.policy_fingerprint,
                "component_id": self.component_id,
                "component_generation":
                    self.component_generation,
                "state": self.state.value,
                "category": self.category.value,
                "reasons": list(self.reasons),
                "evaluated_at":
                    self.evaluated_at.isoformat(),
            },
        )

    @property
    def operational_evidence_authenticated(self):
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


class ThreatClassifier:
    """Classify supplied observations against an explicit policy.

    Reference and generation checks compare caller-supplied values.
    They are not independent verification of runtime state.
    """

    @staticmethod
    def classify(
        observation,
        policy,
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

        if type(policy) is not ThreatClassificationPolicy:
            raise ValueError("Invalid classification policy.")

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
            raise ValueError("Invalid expected formation.")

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

        for label, actual, expected in (
            (
                "COMPONENT",
                observation.component_id,
                expected_component_id,
            ),
            (
                "FORMATION",
                observation.formation,
                expected_formation,
            ),
            (
                "COMPONENT_GENERATION",
                observation.component_generation,
                expected_component_generation,
            ),
            (
                "SENSOR",
                observation.sensor_id,
                expected_sensor_id,
            ),
            (
                "OBSERVER",
                observation.observer_id,
                expected_observer_id,
            ),
        ):
            if actual != expected:
                blocked.append(f"{label}_MISMATCH")

        if observation.observed_at > evaluated_at:
            blocked.append("FUTURE_OBSERVATION")

        elif evaluated_at - observation.observed_at > max_age:
            blocked.append("STALE_OBSERVATION")

        if observation.event_at > evaluated_at:
            blocked.append("FUTURE_EVENT")

        elif evaluated_at - observation.event_at > max_age:
            blocked.append("STALE_EVENT")

        category = ThreatCategory.UNKNOWN

        if blocked:
            state = ClassificationState.BLOCKED
            reasons = tuple(blocked)

        else:
            matched = next(
                (
                    rule for rule in policy.rules
                    if rule.signature == observation.signature
                ),
                None,
            )

            if matched is None:
                state = ClassificationState.UNCLASSIFIED
                reasons = ("NO_EXACT_SIGNATURE_RULE",)

            else:
                state = ClassificationState.CLASSIFIED
                category = matched.category
                reasons = ("EXACT_SIGNATURE_RULE_MATCH",)

        return ThreatClassification(
            observation_id=observation.observation_id,
            policy_fingerprint=policy.policy_fingerprint,
            component_id=observation.component_id,
            component_generation=observation.component_generation,
            state=state,
            category=category,
            reasons=reasons,
            evaluated_at=evaluated_at,
        )
