"""Advisory threat event preparation.

This module recomputes threat assessments and prepares signed
SecurityEvent objects using the existing EventManager contract.

Event signing does not authenticate the originating sensor evidence.
No event delivery, durable persistence or defensive action is performed
by this bridge.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import Enum
import json

from backend.app.models.threat_models import (
    ThreatObservation,
    validate_identifier,
    validate_integer,
    normalize_timestamp,
    fingerprint,
)

from backend.app.core.threat_classifier import (
    ThreatClassificationPolicy,
)

from backend.app.core.threat_assessment import (
    ThreatAssessmentPolicy,
    ThreatAssessmentService,
    ThreatEvidenceQuality,
    ThreatSeverity,
    AssessmentState,
)

from backend.app.core.event_manager import (
    EventManager,
    SecurityEvent,
)


ADVISORY_EVENT_TYPE = "THREAT_ASSESSMENT_ADVISORY"


class EventPreparationState(str, Enum):
    BLOCKED = "BLOCKED"
    INDETERMINATE = "INDETERMINATE"
    PREPARED = "PREPARED"


SEVERITY_MAPPING = {
    ThreatSeverity.INFORMATIONAL: "low",
    ThreatSeverity.LOW: "low",
    ThreatSeverity.MEDIUM: "medium",
    ThreatSeverity.HIGH: "high",
    ThreatSeverity.CRITICAL: "critical",
}


@dataclass(frozen=True, slots=True)
class ThreatEventPreparation:
    state: EventPreparationState
    observation_id: str
    assessment_id: str
    component_id: str
    component_generation: int
    source_formation: str
    target_formation: str
    severity: str | None
    reasons: tuple[str, ...]
    evaluated_at: datetime
    payload_json: str | None

    def payload(self):
        if self.payload_json is None:
            return None

        return json.loads(self.payload_json)

    @property
    def preparation_id(self):
        return fingerprint(
            b"VYURAX:THREAT:EVENT:PREPARATION:V1",
            {
                "state": self.state.value,
                "observation_id": self.observation_id,
                "assessment_id": self.assessment_id,
                "component_id": self.component_id,
                "component_generation":
                    self.component_generation,
                "source_formation": self.source_formation,
                "target_formation": self.target_formation,
                "severity": self.severity,
                "reasons": list(self.reasons),
                "evaluated_at":
                    self.evaluated_at.isoformat(),
                "payload": self.payload(),
            },
        )

    @property
    def operational_evidence_authenticated(self):
        return False

    @property
    def compromise_confirmed(self):
        return False

    @property
    def event_delivery_authorized(self):
        return False

    @property
    def defensive_execution_authorized(self):
        return False

    @property
    def automatic_recovery_authorized(self):
        return False


class ThreatEventIntegration:
    """Prepare advisory events without delivering them."""

    @staticmethod
    def prepare(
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

        evaluated_at = normalize_timestamp(evaluated_at)

        assessment = ThreatAssessmentService.assess(
            observation,
            classification_policy,
            assessment_policy,
            evidence,
            expected_component_id=expected_component_id,
            expected_formation=expected_formation,
            expected_component_generation=
                expected_component_generation,
            expected_sensor_id=expected_sensor_id,
            expected_observer_id=expected_observer_id,
            evaluated_at=evaluated_at,
            max_age=max_age,
        )

        target = (
            "secondary"
            if expected_formation == "primary"
            else "primary"
        )

        payload_json = None
        severity = None

        if assessment.state is AssessmentState.BLOCKED:
            state = EventPreparationState.BLOCKED

        elif assessment.state is not AssessmentState.ASSESSED:
            state = EventPreparationState.INDETERMINATE

        else:
            state = EventPreparationState.PREPARED
            severity = SEVERITY_MAPPING[assessment.severity]

            payload = {
                "schema_version": 1,
                "advisory_only": True,
                "observation_id":
                    observation.observation_id,
                "assessment_id":
                    assessment.assessment_id,
                "classification_id":
                    assessment.classification_id,
                "classification_policy_fingerprint":
                    classification_policy.policy_fingerprint,
                "assessment_policy_fingerprint":
                    assessment_policy.policy_fingerprint,
                "evidence_id": assessment.evidence_id,
                "record_digest": observation.record_digest,
                "component_id": observation.component_id,
                "component_generation":
                    observation.component_generation,
                "formation": observation.formation,
                "layer_id": observation.layer_id,
                "sensor_id": observation.sensor_id,
                "observer_id": observation.observer_id,
                "event_at": observation.event_at.isoformat(),
                "observed_at":
                    observation.observed_at.isoformat(),
                "evaluated_at": evaluated_at.isoformat(),
                "signature": observation.signature.payload(),
                "category": assessment.category.value,
                "severity": assessment.severity.value,
                "confidence": assessment.confidence.value,
                "source_ip": observation.source_ip,
                "destination_ip": observation.destination_ip,
                "source_port": observation.source_port,
                "destination_port": observation.destination_port,
                "protocol": (
                    observation.protocol.value
                    if observation.protocol is not None
                    else None
                ),
                "operational_evidence_authenticated": False,
                "compromise_confirmed": False,
                "defensive_execution_authorized": False,
                "automatic_recovery_authorized": False,
            }

            payload_json = json.dumps(
                payload,
                sort_keys=True,
                separators=(",", ":"),
                allow_nan=False,
            )

        return ThreatEventPreparation(
            state=state,
            observation_id=observation.observation_id,
            assessment_id=assessment.assessment_id,
            component_id=observation.component_id,
            component_generation=
                observation.component_generation,
            source_formation=expected_formation,
            target_formation=target,
            severity=severity,
            reasons=assessment.reasons,
            evaluated_at=evaluated_at,
            payload_json=payload_json,
        )

    @staticmethod
    def create_advisory_event(
        event_manager,
        observation,
        classification_policy,
        assessment_policy,
        evidence,
        **context,
    ):
        """Recompute preparation before calling EventManager.

        A fresh event may have a new event ID and timestamp.
        Durable idempotency belongs to the persistence layer.
        """

        if type(event_manager) is not EventManager:
            raise ValueError("Invalid event manager.")

        # Prevent this preparation bridge from writing into a
        # durable outbox through a configured EventManager.
        if not hasattr(event_manager, "event_store"):
            raise ValueError(
                "EventManager persistence boundary unavailable."
            )

        if event_manager.event_store is not None:
            raise ValueError(
                "Persistent EventManager is not permitted."
            )

        preparation = ThreatEventIntegration.prepare(
            observation,
            classification_policy,
            assessment_policy,
            evidence,
            **context,
        )

        if preparation.state is not EventPreparationState.PREPARED:
            raise ValueError("Threat event preparation rejected.")

        if (
            event_manager.local_formation
            != preparation.source_formation
        ):
            raise ValueError("EventManager formation mismatch.")

        payload = preparation.payload()

        payload["preparation_id"] = (
            preparation.preparation_id
        )

        event = event_manager.create_event(
            target_formation=preparation.target_formation,
            layer_id=1,
            event_type=ADVISORY_EVENT_TYPE,
            severity=preparation.severity,
            component_id=preparation.component_id,
            payload=payload,
        )

        if type(event) is not SecurityEvent:
            raise RuntimeError("Unexpected event result.")

        return event
