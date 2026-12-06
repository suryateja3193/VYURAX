"""Permanent advisory threat event integration regressions."""

from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone
from itertools import product

import pytest

from backend.app.models.threat_models import (
    ThreatObservation,
    ThreatCategory,
    SignatureIdentity,
    NetworkProtocol,
)

from backend.app.core.threat_classifier import (
    ThreatClassificationPolicy,
    ThreatClassificationRule,
)

from backend.app.core.threat_assessment import (
    ThreatAssessmentPolicy,
    ThreatEvidenceQuality,
    ThreatSeverity,
    SeverityRule,
    EVIDENCE_CHECKS,
)

from backend.app.core.event_manager import (
    EventManager,
    SecurityEvent,
)

from backend.app.core.threat_event_integration import (
    ThreatEventIntegration,
    EventPreparationState,
    ADVISORY_EVENT_TYPE,
    SEVERITY_MAPPING,
)

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
LIMIT = timedelta(seconds=60)

# Synthetic laboratory key, never used in the runtime.
TEST_KEY = b"test-only-threat-event-key-1234567890"

SIG = SignatureIdentity(1, 1000001, 1)

CLASSIFICATION = ThreatClassificationPolicy(
    "laboratory-classification",
    "1",
    (
        ThreatClassificationRule(
            SIG,
            ThreatCategory.RECONNAISSANCE,
        ),
    ),
)


def assessment_policy(severity=ThreatSeverity.HIGH):
    return ThreatAssessmentPolicy(
        "laboratory-assessment",
        "1",
        CLASSIFICATION.policy_fingerprint,
        (
            SeverityRule(
                ThreatCategory.RECONNAISSANCE,
                severity,
            ),
        ),
    )


def observation(**changes):
    values = {
        "component_id": "L1-PRIMARY-ACTIVE",
        "formation": "primary",
        "layer_id": 1,
        "component_generation": 2,
        "sensor_id": "laboratory-sensor",
        "observer_id": "laboratory-observer",
        "record_digest": "a" * 64,
        "event_at": NOW,
        "observed_at": NOW,
        "signature": SIG,
        "source_ip": "192.0.2.10",
        "destination_ip": "198.51.100.20",
        "protocol": NetworkProtocol.TCP,
        "source_port": 50000,
        "destination_port": 443,
    }

    values.update(changes)
    return ThreatObservation(**values)


def quality(item, **changes):
    values = {
        "observation_id": item.observation_id,
        "component_id": item.component_id,
        "observer_id": item.observer_id,
        "observed_at": NOW,
        **{
            name: True
            for name in EVIDENCE_CHECKS
        },
    }

    values.update(changes)
    return ThreatEvidenceQuality(**values)


def arguments(item=None, **changes):
    item = observation() if item is None else item

    values = {
        "observation": item,
        "classification_policy": CLASSIFICATION,
        "assessment_policy": assessment_policy(),
        "evidence": quality(item),
        "expected_component_id": item.component_id,
        "expected_formation": item.formation,
        "expected_component_generation":
            item.component_generation,
        "expected_sensor_id": item.sensor_id,
        "expected_observer_id": item.observer_id,
        "evaluated_at": NOW,
        "max_age": LIMIT,
    }

    values.update(changes)
    return values


def prepare(item=None, **changes):
    return ThreatEventIntegration.prepare(
        **arguments(item, **changes)
    )


def manager(formation="primary"):
    return EventManager(
        local_formation=formation,
        shared_secret=TEST_KEY,
    )


def assert_no_authority(result):
    for name in (
        "operational_evidence_authenticated",
        "compromise_confirmed",
        "event_delivery_authorized",
        "defensive_execution_authorized",
        "automatic_recovery_authorized",
    ):
        assert getattr(result, name) is False


def test_preparation_preserves_threat_identity():
    item = observation()
    result = prepare(item)
    payload = result.payload()

    assert result.state is EventPreparationState.PREPARED
    assert result.observation_id == item.observation_id
    assert payload["observation_id"] == item.observation_id
    assert payload["assessment_id"] == result.assessment_id
    assert payload["component_generation"] == 2
    assert payload["record_digest"] == item.record_digest
    assert payload["signature"] == item.signature.payload()
    assert payload["advisory_only"] is True
    assert_no_authority(result)


@pytest.mark.parametrize(
    "formation,target",
    [
        ("primary", "secondary"),
        ("secondary", "primary"),
    ],
)
def test_formation_routing(formation, target):
    result = prepare(observation(formation=formation))

    assert result.source_formation == formation
    assert result.target_formation == target
    assert_no_authority(result)


@pytest.mark.parametrize(
    "severity,expected",
    list(SEVERITY_MAPPING.items()),
)
def test_explicit_event_severity_mapping(severity, expected):
    result = prepare(
        assessment_policy=assessment_policy(severity)
    )

    assert result.state is EventPreparationState.PREPARED
    assert result.severity == expected
    assert result.payload()["severity"] == severity.value


@pytest.mark.parametrize(
    "measurements",
    list(product((True, False, None), repeat=4)),
)
def test_evidence_quality_preparation_matrix(measurements):
    item = observation()

    result = prepare(
        item,
        evidence=quality(
            item,
            **dict(zip(EVIDENCE_CHECKS, measurements))
        ),
    )

    mandatory = measurements[:3]

    if False in mandatory:
        assert result.state is EventPreparationState.BLOCKED
        assert result.payload() is None

    elif None in mandatory:
        assert result.state is EventPreparationState.INDETERMINATE
        assert result.payload() is None

    else:
        assert result.state is EventPreparationState.PREPARED

        assert result.payload()["confidence"] == {
            True: "HIGH",
            False: "LOW",
            None: "MEDIUM",
        }[measurements[3]]

    assert_no_authority(result)


@pytest.mark.parametrize(
    "field,value",
    [
        ("expected_component_id", "another-component"),
        ("expected_formation", "secondary"),
        ("expected_component_generation", 3),
        ("expected_sensor_id", "another-sensor"),
        ("expected_observer_id", "another-observer"),
    ],
)
def test_identity_mismatch_blocks_event(field, value):
    result = prepare(**{field: value})

    assert result.state is EventPreparationState.BLOCKED
    assert result.payload() is None
    assert result.severity is None
    assert_no_authority(result)


@pytest.mark.parametrize(
    "seconds,state",
    [
        (0, EventPreparationState.PREPARED),
        (1, EventPreparationState.PREPARED),
        (59, EventPreparationState.PREPARED),
        (60, EventPreparationState.PREPARED),
        (61, EventPreparationState.BLOCKED),
        (-1, EventPreparationState.BLOCKED),
    ],
)
def test_freshness_boundary(seconds, state):
    result = prepare(
        evaluated_at=NOW + timedelta(seconds=seconds)
    )

    assert result.state is state


def test_missing_evidence_prevents_event():
    result = prepare(evidence=None)

    assert result.state is EventPreparationState.INDETERMINATE
    assert result.payload() is None


def test_unknown_signature_prevents_event():
    item = observation(
        signature=SignatureIdentity(1, 1000002, 1)
    )

    result = prepare(item)

    assert result.state is EventPreparationState.INDETERMINATE
    assert result.payload() is None


def test_missing_severity_rule_prevents_event():
    result = prepare(
        assessment_policy=replace(
            assessment_policy(),
            severity_rules=(),
        )
    )

    assert result.state is EventPreparationState.INDETERMINATE
    assert result.payload() is None


def test_policy_fingerprint_mismatch():
    result = prepare(
        assessment_policy=replace(
            assessment_policy(),
            classification_policy_fingerprint="f" * 64,
        )
    )

    assert result.state is EventPreparationState.BLOCKED


def test_payload_contains_no_operational_authority():
    payload = prepare().payload()

    for name in (
        "operational_evidence_authenticated",
        "compromise_confirmed",
        "defensive_execution_authorized",
        "automatic_recovery_authorized",
    ):
        assert payload[name] is False


def test_payload_is_detached():
    result = prepare()
    before = result.preparation_id

    payload = result.payload()
    payload["signature"]["signature_id"] = 20

    assert result.preparation_id == before
    assert result.payload()["signature"]["signature_id"] != 20


def test_preparation_is_immutable():
    result = prepare()

    with pytest.raises(FrozenInstanceError):
        result.payload_json = "{}"


def test_deterministic_preparation():
    assert prepare() == prepare()
    assert prepare().preparation_id == prepare().preparation_id


def test_preparation_binds_evidence():
    item = observation()

    first = prepare(item)
    second = prepare(
        item,
        evidence=quality(
            item,
            independent_corroboration_reported=False,
        ),
    )

    assert first.preparation_id != second.preparation_id


def test_preparation_binds_generation():
    assert (
        prepare().preparation_id
        != prepare(
            observation(component_generation=3)
        ).preparation_id
    )


@pytest.mark.parametrize(
    "formation,target",
    [
        ("primary", "secondary"),
        ("secondary", "primary"),
    ],
)
def test_existing_event_manager_integration(formation, target):
    item = observation(formation=formation)
    sender = manager(formation)

    event = ThreatEventIntegration.create_advisory_event(
        sender,
        **arguments(item),
    )

    assert type(event) is SecurityEvent
    assert event.source_formation == formation
    assert event.target_formation == target
    assert event.layer_id == 1
    assert event.event_type == ADVISORY_EVENT_TYPE
    assert event.component_id == item.component_id
    assert event.payload["observation_id"] == item.observation_id
    assert event.payload["preparation_id"] == (
        prepare(item).preparation_id
    )
    assert event.payload["advisory_only"] is True
    assert bool(event.signature)


def test_event_manager_formation_mismatch():
    with pytest.raises(ValueError):
        ThreatEventIntegration.create_advisory_event(
            manager("secondary"),
            **arguments(),
        )


def test_unassessed_event_rejected():
    with pytest.raises(ValueError):
        ThreatEventIntegration.create_advisory_event(
            manager(),
            **arguments(evidence=None),
        )


def test_persistent_event_manager_rejected():
    sender = manager()

    # Non-operational sentinel: no database is opened.
    sender.event_store = object()

    with pytest.raises(ValueError):
        ThreatEventIntegration.create_advisory_event(
            sender,
            **arguments(),
        )


@pytest.mark.parametrize(
    "value",
    [None, True, 1, {}, [], "invalid"],
)
def test_invalid_event_manager(value):
    with pytest.raises(ValueError):
        ThreatEventIntegration.create_advisory_event(
            value,
            **arguments(),
        )


@pytest.mark.parametrize(
    "field",
    ["observation", "classification_policy",
     "assessment_policy"],
)
@pytest.mark.parametrize(
    "value",
    [None, True, 1, {}, [], "invalid"],
)
def test_invalid_integration_input(field, value):
    values = arguments()
    values[field] = value

    with pytest.raises(ValueError):
        ThreatEventIntegration.prepare(**values)


@pytest.mark.parametrize(
    "value",
    [None, True, 60, timedelta(0), timedelta(seconds=-1)],
)
def test_invalid_freshness_threshold(value):
    with pytest.raises(ValueError):
        prepare(max_age=value)


@pytest.mark.parametrize(
    "value",
    [None, True, "now", datetime(2026, 1, 1)],
)
def test_invalid_evaluation_timestamp(value):
    with pytest.raises(ValueError):
        prepare(evaluated_at=value)


def test_no_delivery_or_defensive_methods():
    for name in (
        "deliver", "dispatch", "ingest", "apply_action",
        "block_host", "recover", "rotate", "remediate",
        "authorize", "set_component_status",
    ):
        assert not hasattr(ThreatEventIntegration, name)
