"""Permanent corrected advisory authentication regressions."""

from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone
import copy
import sqlite3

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

from backend.app.core.event_manager import EventManager

from backend.app.core.threat_event_integration import (
    ThreatEventIntegration,
)

from backend.app.core.threat_evidence_store import (
    LaboratoryThreatEvidenceStore,
)

from backend.app.core.threat_event_routing import (
    AdvisoryRoutingService,
    AdvisoryRoutingState,
    MAX_ENVELOPE_AGE,
)

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
LIMIT = timedelta(seconds=60)

TEST_KEY = b"test-only-advisory-routing-key-123456"
OTHER_KEY = b"test-only-different-routing-key-12345"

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

ASSESSMENT = ThreatAssessmentPolicy(
    "laboratory-assessment",
    "1",
    CLASSIFICATION.policy_fingerprint,
    (
        SeverityRule(
            ThreatCategory.RECONNAISSANCE,
            ThreatSeverity.HIGH,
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
        "assessment_policy": ASSESSMENT,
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


def manager(formation, key=TEST_KEY, skew=300):
    return EventManager(
        local_formation=formation,
        shared_secret=key,
        max_clock_skew_seconds=skew,
    )


@pytest.fixture
def database_path(tmp_path):
    directory = tmp_path / "private-evidence"
    directory.mkdir(mode=0o700)

    return directory / "threat-evidence.sqlite3"


@pytest.fixture
def store(database_path):
    return LaboratoryThreatEvidenceStore(database_path)


def setup_case(store, item=None, persist=True):
    item = observation() if item is None else item
    values = arguments(item)

    target = (
        "secondary"
        if item.formation == "primary"
        else "primary"
    )

    sender = manager(item.formation)
    receiver = manager(target)

    if persist:
        store.persist(**values)

    event = ThreatEventIntegration.create_advisory_event(
        sender,
        **values,
    )

    # Synthetic deterministic envelope timestamp.
    event.timestamp = NOW.isoformat()
    event.signature = sender._calculate_signature(event)

    return event, sender, receiver, values


def assess_case(store, case=None, **changes):
    event, sender, receiver, values = (
        setup_case(store) if case is None else case
    )

    values = dict(values)

    values.update({
        "event": event,
        "store": store,
        "receiver": receiver,
        "received_at": NOW,
    })

    values.update(changes)

    return AdvisoryRoutingService.assess(**values)


def altered_event(case, field, value, resign=False):
    event = copy.deepcopy(case[0])
    setattr(event, field, value)

    if resign:
        event.signature = case[1]._calculate_signature(event)

    return event


def assert_no_authority(result):
    for name in (
        "operational_evidence_authenticated",
        "compromise_confirmed",
        "event_delivery_authorized",
        "defensive_execution_authorized",
        "automatic_recovery_authorized",
        "firewall_modification_authorized",
        "defensive_rotation_authorized",
        "remediation_authorized",
        "durable_replay_protection_established",
    ):
        assert getattr(result, name) is False


@pytest.mark.parametrize(
    "formation,target",
    [
        ("primary", "secondary"),
        ("secondary", "primary"),
    ],
)
def test_real_existing_hmac_contract(
    store, formation, target
):
    case = setup_case(
        store,
        observation(formation=formation),
    )

    result = assess_case(store, case)

    assert result.state is (
        AdvisoryRoutingState.VERIFIED_ADVISORY
    )

    assert result.signature_consistent is True
    assert result.envelope_fresh is True
    assert result.persisted_evidence_consistent is True
    assert result.source_formation == formation
    assert result.target_formation == target
    assert len(result.event_fingerprint) == 64
    assert_no_authority(result)


def test_wrong_signing_key_rejected(store):
    result = assess_case(
        store,
        receiver=manager("secondary", OTHER_KEY),
    )

    assert result.state is AdvisoryRoutingState.BLOCKED
    assert result.signature_consistent is False


def test_wrong_receiving_formation_rejected(store):
    result = assess_case(
        store,
        receiver=manager("primary"),
    )

    assert result.state is AdvisoryRoutingState.BLOCKED
    assert "RECEIVER_FORMATION_MISMATCH" in result.reasons


@pytest.mark.parametrize(
    "value",
    [None, True, "", "a" * 63, "A" * 64, "g" * 64],
)
def test_invalid_signature_format(store, value):
    case = setup_case(store)

    result = assess_case(
        store,
        case,
        event=altered_event(
            case, "signature", value
        ),
    )

    assert result.state is AdvisoryRoutingState.BLOCKED
    assert result.signature_consistent is False


def test_tampered_signature_rejected(store):
    case = setup_case(store)

    original = case[0].signature
    replacement = (
        "0" if original[0] != "0" else "1"
    ) + original[1:]

    result = assess_case(
        store,
        case,
        event=altered_event(
            case, "signature", replacement
        ),
    )

    assert result.state is AdvisoryRoutingState.BLOCKED
    assert result.signature_consistent is False


@pytest.mark.parametrize(
    "field,value",
    [
        ("event_type", "ASLFR_RECOVERY"),
        ("event_type", "CADR_ROTATION"),
        ("event_type", "ACRR_REMEDIATION"),
        ("event_type", "FIREWALL_ACTION"),
        ("source_formation", "secondary"),
        ("target_formation", "primary"),
        ("component_id", "other-component"),
        ("layer_id", 2),
        ("layer_id", True),
        ("severity", "critical"),
        ("event_id", ""),
    ],
)
@pytest.mark.parametrize("resign", [False, True])
def test_wrong_envelope_metadata_blocked(
    store, field, value, resign
):
    case = setup_case(store)

    result = assess_case(
        store,
        case,
        event=altered_event(
            case, field, value, resign
        ),
    )

    assert result.state is AdvisoryRoutingState.BLOCKED
    assert_no_authority(result)


@pytest.mark.parametrize(
    "field,value",
    [
        ("advisory_only", False),
        ("defensive_execution_authorized", True),
        ("automatic_recovery_authorized", True),
        ("compromise_confirmed", True),
        ("operational_evidence_authenticated", True),
        ("component_generation", 3),
        ("observation_id", "f" * 64),
        ("assessment_id", "f" * 64),
        ("preparation_id", "f" * 64),
        ("record_digest", "f" * 64),
        ("confidence", "LOW"),
        ("severity", "CRITICAL"),
        ("unexpected_instruction", "execute"),
    ],
)
@pytest.mark.parametrize("resign", [False, True])
def test_modified_payload_rejected(
    store, field, value, resign
):
    case = setup_case(store)

    payload = copy.deepcopy(case[0].payload)
    payload[field] = value

    result = assess_case(
        store,
        case,
        event=altered_event(
            case, "payload", payload, resign
        ),
    )

    assert result.state is AdvisoryRoutingState.BLOCKED
    assert "EVENT_PAYLOAD_MISMATCH" in result.reasons

    if resign:
        assert result.signature_consistent is True
    else:
        assert result.signature_consistent is False

    assert_no_authority(result)


@pytest.mark.parametrize(
    "age,expected",
    [
        (-1, AdvisoryRoutingState.BLOCKED),
        (0, AdvisoryRoutingState.VERIFIED_ADVISORY),
        (1, AdvisoryRoutingState.VERIFIED_ADVISORY),
        (299, AdvisoryRoutingState.VERIFIED_ADVISORY),
        (300, AdvisoryRoutingState.VERIFIED_ADVISORY),
        (301, AdvisoryRoutingState.BLOCKED),
        (600, AdvisoryRoutingState.BLOCKED),
    ],
)
def test_envelope_freshness(store, age, expected):
    result = assess_case(
        store,
        received_at=NOW + timedelta(seconds=age),
    )

    assert result.state is expected
    assert_no_authority(result)


def test_future_signed_envelope_rejected(store):
    case = setup_case(store)

    timestamp = (
        NOW + timedelta(seconds=1)
    ).isoformat()

    result = assess_case(
        store,
        case,
        event=altered_event(
            case, "timestamp", timestamp, True
        ),
    )

    assert result.state is AdvisoryRoutingState.BLOCKED
    assert "FUTURE_EVENT_ENVELOPE" in result.reasons
    assert result.signature_consistent is True


def test_envelope_cannot_precede_assessment(store):
    case = setup_case(store)

    timestamp = (
        NOW - timedelta(seconds=1)
    ).isoformat()

    result = assess_case(
        store,
        case,
        event=altered_event(
            case, "timestamp", timestamp, True
        ),
    )

    assert result.state is AdvisoryRoutingState.BLOCKED
    assert "ENVELOPE_PRECEDES_ASSESSMENT" in result.reasons


@pytest.mark.parametrize(
    "timestamp",
    [None, True, "", "invalid", "2026-01-01T00:00:00"],
)
def test_invalid_signed_timestamp(store, timestamp):
    case = setup_case(store)

    result = assess_case(
        store,
        case,
        event=altered_event(
            case, "timestamp", timestamp, True
        ),
    )

    assert result.state is AdvisoryRoutingState.BLOCKED
    assert "INVALID_EVENT_TIMESTAMP" in result.reasons


@pytest.mark.parametrize(
    "age,expected",
    [
        (29, AdvisoryRoutingState.VERIFIED_ADVISORY),
        (30, AdvisoryRoutingState.VERIFIED_ADVISORY),
        (31, AdvisoryRoutingState.BLOCKED),
    ],
)
def test_receiver_clock_limit(store, age, expected):
    result = assess_case(
        store,
        receiver=manager("secondary", skew=30),
        received_at=NOW + timedelta(seconds=age),
    )

    assert result.state is expected


@pytest.mark.parametrize(
    "age,expected",
    [
        (9, AdvisoryRoutingState.VERIFIED_ADVISORY),
        (10, AdvisoryRoutingState.VERIFIED_ADVISORY),
        (11, AdvisoryRoutingState.BLOCKED),
    ],
)
def test_explicit_envelope_limit(store, age, expected):
    result = assess_case(
        store,
        max_envelope_age=timedelta(seconds=10),
        received_at=NOW + timedelta(seconds=age),
    )

    assert result.state is expected


@pytest.mark.parametrize(
    "value",
    [
        None, True, 300,
        timedelta(0),
        timedelta(seconds=-1),
        MAX_ENVELOPE_AGE + timedelta(seconds=1),
    ],
)
def test_invalid_envelope_policy(store, value):
    with pytest.raises(ValueError):
        assess_case(
            store,
            max_envelope_age=value,
        )


@pytest.mark.parametrize(
    "value",
    [None, True, "now", datetime(2026, 1, 1)],
)
def test_invalid_receipt_timestamp(store, value):
    with pytest.raises(ValueError):
        assess_case(
            store,
            received_at=value,
        )


def test_missing_persisted_evidence(store):
    case = setup_case(store, persist=False)
    result = assess_case(store, case)

    assert result.state is (
        AdvisoryRoutingState.INDETERMINATE
    )

    assert result.signature_consistent is True
    assert result.persisted_evidence_consistent is False
    assert_no_authority(result)


def test_persisted_evidence_mismatch(store):
    case = setup_case(store)

    item = case[3]["observation"]

    result = assess_case(
        store,
        case,
        evidence=quality(
            item,
            independent_corroboration_reported=False,
        ),
    )

    assert result.state is AdvisoryRoutingState.BLOCKED
    assert "PERSISTED_EVIDENCE_MISMATCH" in result.reasons


def test_corrupt_persisted_evidence(
    store, database_path
):
    case = setup_case(store)

    with sqlite3.connect(database_path) as connection:
        connection.execute(
            "UPDATE threat_advisory_evidence "
            "SET payload_json = '{}'"
        )

    result = assess_case(store, case)

    assert result.state is AdvisoryRoutingState.BLOCKED
    assert "PERSISTED_EVIDENCE_CORRUPT" in result.reasons


def test_missing_quality_remains_indeterminate(store):
    result = assess_case(store, evidence=None)

    assert result.state is (
        AdvisoryRoutingState.INDETERMINATE
    )

    assert_no_authority(result)


@pytest.mark.parametrize(
    "field,value",
    [
        ("expected_component_id", "other-component"),
        ("expected_formation", "secondary"),
        ("expected_component_generation", 3),
        ("expected_sensor_id", "other-sensor"),
        ("expected_observer_id", "other-observer"),
    ],
)
def test_observation_identity_mismatch(
    store, field, value
):
    result = assess_case(
        store,
        **{field: value},
    )

    assert result.state is AdvisoryRoutingState.BLOCKED


@pytest.mark.parametrize("seconds", [-1, 61, 300])
def test_invalid_observation_freshness(store, seconds):
    result = assess_case(
        store,
        evaluated_at=NOW + timedelta(seconds=seconds),
    )

    assert result.state is AdvisoryRoutingState.BLOCKED


def test_persistent_receiver_rejected(store):
    receiver = manager("secondary")
    receiver.event_store = object()

    with pytest.raises(ValueError):
        assess_case(
            store,
            receiver=receiver,
        )


@pytest.mark.parametrize(
    "value", [None, True, 1, {}, [], "invalid"]
)
def test_invalid_receiver(store, value):
    with pytest.raises(ValueError):
        assess_case(store, receiver=value)


@pytest.mark.parametrize(
    "value", [None, True, 1, {}, [], "invalid"]
)
def test_invalid_event(store, value):
    with pytest.raises(ValueError):
        assess_case(store, event=value)


def test_arbitrary_verifier_not_accepted(store):
    with pytest.raises(TypeError):
        assess_case(
            store,
            signature_verifier=lambda event: True,
        )


def test_actual_event_manager_timestamp(store):
    values = arguments()
    store.persist(**values)

    sender = manager("primary")
    receiver = manager("secondary")

    event = ThreatEventIntegration.create_advisory_event(
        sender,
        **values,
    )

    result = AdvisoryRoutingService.assess(
        event=event,
        store=store,
        receiver=receiver,
        received_at=datetime.now(timezone.utc),
        **values,
    )

    assert result.state is (
        AdvisoryRoutingState.VERIFIED_ADVISORY
    )

    assert result.signature_consistent is True


def test_receiver_inventory_unchanged(store):
    case = setup_case(store)
    receiver = case[2]

    before = dict(receiver.received_events)
    fingerprints = dict(
        receiver.received_event_fingerprints
    )

    for _ in range(5):
        result = assess_case(store, case)

        assert result.state is (
            AdvisoryRoutingState.VERIFIED_ADVISORY
        )

        assert_no_authority(result)

    assert dict(receiver.received_events) == before

    assert (
        dict(receiver.received_event_fingerprints)
        == fingerprints
    )

    assert store.count() == 1


def test_event_fingerprint_binds_envelope(store):
    case = setup_case(store)

    first = assess_case(store, case)

    changed = altered_event(
        case,
        "event_id",
        "different-advisory-id",
        True,
    )

    second = assess_case(
        store,
        case,
        event=changed,
    )

    assert first.event_fingerprint != second.event_fingerprint
    assert first.assessment_id != second.assessment_id


def test_deterministic_assessment(store):
    case = setup_case(store)

    first = assess_case(store, case)
    second = assess_case(store, case)

    assert first == second
    assert first.assessment_id == second.assessment_id


def test_immutable_assessment(store):
    result = assess_case(store)

    with pytest.raises(FrozenInstanceError):
        result.state = AdvisoryRoutingState.BLOCKED


def test_timezone_normalization(store):
    case = setup_case(store)
    offset = timezone(timedelta(hours=5, minutes=30))

    result = assess_case(
        store,
        case,
        received_at=NOW.astimezone(offset),
    )

    assert result == assess_case(store, case)
    assert result.received_at.tzinfo is timezone.utc


def test_no_operational_methods():
    for name in (
        "deliver",
        "dispatch",
        "enqueue",
        "accept_event",
        "receive_event",
        "apply_action",
        "block_host",
        "recover",
        "rotate",
        "remediate",
        "authorize",
        "modify_network",
        "set_component_status",
    ):
        assert not hasattr(AdvisoryRoutingService, name)
