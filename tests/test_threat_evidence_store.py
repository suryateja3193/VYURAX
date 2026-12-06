"""Permanent laboratory threat evidence persistence tests."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone
from itertools import product
from pathlib import Path
import json
import os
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

from backend.app.core.threat_evidence_store import (
    LaboratoryThreatEvidenceStore,
    PersistenceState,
    ThreatEvidenceConflict,
    ThreatEvidenceIntegrityError,
)

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
LIMIT = timedelta(seconds=60)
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


@pytest.fixture
def database_path(tmp_path):
    directory = tmp_path / "private-evidence"
    directory.mkdir(mode=0o700)

    return directory / "threat-evidence.sqlite3"


@pytest.fixture
def store(database_path):
    return LaboratoryThreatEvidenceStore(
        database_path
    )


def assert_no_authority(receipt):
    assert receipt.event_delivery_authorized is False
    assert receipt.defensive_execution_authorized is False

    assert (
        receipt.record.operational_evidence_authenticated
        is False
    )

    assert receipt.record.event_delivery_authorized is False

    assert (
        receipt.record.defensive_execution_authorized
        is False
    )


def test_insert_and_retrieve(store):
    receipt = store.persist(**arguments())

    assert receipt.state is PersistenceState.INSERTED
    assert store.count() == 1

    assert (
        store.get(receipt.record.record_key)
        == receipt.record
    )

    assert_no_authority(receipt)


@pytest.mark.parametrize("count", [1, 2, 5, 10])
def test_persistent_duplicate_detection(store, count):
    first = store.persist(**arguments())

    for _ in range(count):
        duplicate = store.persist(**arguments())

        assert duplicate.state is PersistenceState.DUPLICATE
        assert duplicate.record == first.record
        assert_no_authority(duplicate)

    assert store.count() == 1


def test_restart_safe_retrieval(database_path, store):
    first = store.persist(**arguments())

    restarted = LaboratoryThreatEvidenceStore(
        database_path
    )

    assert restarted.count() == 1

    assert (
        restarted.get(first.record.record_key)
        == first.record
    )

    assert (
        restarted.persist(**arguments()).state
        is PersistenceState.DUPLICATE
    )


def test_distinct_records_are_preserved(store):
    first = store.persist(**arguments())

    second = store.persist(**arguments(
        observation(record_digest="b" * 64)
    ))

    assert second.state is PersistenceState.INSERTED

    assert (
        first.record.record_key
        != second.record.record_key
    )

    assert store.count() == 2


@pytest.mark.parametrize(
    "field,value",
    [
        ("component_id", "another-component"),
        ("component_generation", 3),
        ("formation", "secondary"),
        ("sensor_id", "another-sensor"),
    ],
)
def test_distinct_evidence_identity_scope(
    store, field, value
):
    first = store.persist(**arguments())

    second = store.persist(**arguments(
        observation(**{field: value})
    ))

    assert second.state is PersistenceState.INSERTED

    assert (
        first.record.record_key
        != second.record.record_key
    )

    assert store.count() == 2


@pytest.mark.parametrize(
    "field,value",
    [
        ("source_ip", "192.0.2.11"),
        ("destination_ip", "198.51.100.21"),
        ("source_port", 50001),
        ("destination_port", 8443),
        ("protocol", NetworkProtocol.UDP),
        ("reported_severity", 3),
        ("observer_id", "another-observer"),
        ("event_at", NOW - timedelta(seconds=1)),
    ],
)
def test_conflicting_record_rejected(
    store, field, value
):
    first = store.persist(**arguments())

    with pytest.raises(ThreatEvidenceConflict):
        store.persist(**arguments(
            observation(**{field: value})
        ))

    assert store.count() == 1

    assert (
        store.get(first.record.record_key)
        == first.record
    )


@pytest.mark.parametrize("value", [False, None])
def test_conflicting_evidence_quality_rejected(
    store, value
):
    item = observation()
    first = store.persist(**arguments(item))

    with pytest.raises(ThreatEvidenceConflict):
        store.persist(**arguments(
            item,
            evidence=quality(
                item,
                independent_corroboration_reported=value,
            ),
        ))

    assert store.count() == 1

    assert (
        store.get(first.record.record_key)
        == first.record
    )


def test_changed_assessment_policy_conflicts(store):
    store.persist(**arguments())

    changed = replace(
        ASSESSMENT,
        policy_version="2",
    )

    with pytest.raises(ThreatEvidenceConflict):
        store.persist(**arguments(
            assessment_policy=changed
        ))

    assert store.count() == 1


def test_changed_evaluation_time_conflicts(store):
    store.persist(**arguments())

    with pytest.raises(ThreatEvidenceConflict):
        store.persist(**arguments(
            evaluated_at=NOW + timedelta(seconds=1)
        ))

    assert store.count() == 1


@pytest.mark.parametrize(
    "measurements",
    list(product((True, False, None), repeat=4)),
)
def test_evidence_quality_persistence_matrix(
    store, measurements
):
    item = observation()

    supplied = quality(
        item,
        **dict(zip(EVIDENCE_CHECKS, measurements))
    )

    mandatory = measurements[:3]

    if False in mandatory or None in mandatory:
        with pytest.raises(ValueError):
            store.persist(**arguments(
                item,
                evidence=supplied,
            ))

        assert store.count() == 0

    else:
        receipt = store.persist(**arguments(
            item,
            evidence=supplied,
        ))

        assert receipt.state is PersistenceState.INSERTED
        assert store.count() == 1
        assert_no_authority(receipt)


@pytest.mark.parametrize(
    "field,value",
    [
        ("expected_component_id", "wrong-component"),
        ("expected_formation", "secondary"),
        ("expected_component_generation", 3),
        ("expected_sensor_id", "wrong-sensor"),
        ("expected_observer_id", "wrong-observer"),
    ],
)
def test_identity_failure_not_persisted(
    store, field, value
):
    with pytest.raises(ValueError):
        store.persist(**arguments(
            **{field: value}
        ))

    assert store.count() == 0


@pytest.mark.parametrize("seconds", [-1, 61, 300])
def test_invalid_freshness_not_persisted(store, seconds):
    with pytest.raises(ValueError):
        store.persist(**arguments(
            evaluated_at=NOW + timedelta(
                seconds=seconds
            )
        ))

    assert store.count() == 0


def test_missing_evidence_not_persisted(store):
    with pytest.raises(ValueError):
        store.persist(**arguments(evidence=None))

    assert store.count() == 0


def test_unknown_signature_not_persisted(store):
    with pytest.raises(ValueError):
        store.persist(**arguments(
            observation(
                signature=SignatureIdentity(1, 999999, 1)
            )
        ))

    assert store.count() == 0


@pytest.mark.parametrize(
    "value",
    [
        None, True, 1, "", "a" * 63,
        "A" * 64, "g" * 64,
    ],
)
def test_invalid_retrieval_key(store, value):
    with pytest.raises(ValueError):
        store.get(value)


def test_unknown_record_returns_none(store):
    assert store.get("f" * 64) is None


def test_payload_is_detached(store):
    receipt = store.persist(**arguments())

    payload = receipt.record.payload()
    payload["signature"]["signature_id"] = 2

    original = store.get(
        receipt.record.record_key
    )

    assert (
        original.payload()["signature"]["signature_id"]
        == SIG.signature_id
    )


def test_immutable_receipt(store):
    receipt = store.persist(**arguments())

    with pytest.raises(FrozenInstanceError):
        receipt.state = PersistenceState.DUPLICATE


def test_immutable_record(store):
    receipt = store.persist(**arguments())

    with pytest.raises(FrozenInstanceError):
        receipt.record.payload_json = "{}"


@pytest.mark.parametrize(
    "column,value",
    [
        ("content_digest", "f" * 64),
        ("preparation_id", "f" * 64),
        ("observation_id", "f" * 64),
        ("assessment_id", "f" * 64),
        ("payload_json", "{}"),
        ("payload_json", "invalid-json"),
    ],
)
def test_corrupt_record_detected(
    database_path, store, column, value
):
    receipt = store.persist(**arguments())

    with sqlite3.connect(database_path) as connection:
        connection.execute(
            f"UPDATE threat_advisory_evidence "
            f"SET {column} = ? WHERE record_key = ?",
            (
                value,
                receipt.record.record_key,
            ),
        )

    with pytest.raises(ThreatEvidenceIntegrityError):
        store.get(receipt.record.record_key)

    with pytest.raises(ThreatEvidenceIntegrityError):
        store.persist(**arguments())


def test_authority_marker_tampering_detected(
    database_path, store
):
    receipt = store.persist(**arguments())

    payload = receipt.record.payload()
    payload["defensive_execution_authorized"] = True

    with sqlite3.connect(database_path) as connection:
        connection.execute(
            """
            UPDATE threat_advisory_evidence
            SET payload_json = ?
            WHERE record_key = ?
            """,
            (
                json.dumps(payload),
                receipt.record.record_key,
            ),
        )

    with pytest.raises(ThreatEvidenceIntegrityError):
        store.get(receipt.record.record_key)


def test_unexpected_schema_rejected(
    database_path, store
):
    with sqlite3.connect(database_path) as connection:
        connection.execute(
            "CREATE TABLE unexpected (id INTEGER)"
        )

    with pytest.raises(ThreatEvidenceIntegrityError):
        LaboratoryThreatEvidenceStore(database_path)

    with pytest.raises(ThreatEvidenceIntegrityError):
        store.count()


def test_preexisting_unrelated_database_rejected(
    database_path
):
    with sqlite3.connect(database_path) as connection:
        connection.execute(
            "CREATE TABLE unrelated (id INTEGER)"
        )

    database_path.chmod(0o600)

    with pytest.raises(ThreatEvidenceIntegrityError):
        LaboratoryThreatEvidenceStore(database_path)


def test_relative_database_path_rejected():
    with pytest.raises(ValueError):
        LaboratoryThreatEvidenceStore(
            "threat-evidence.sqlite3"
        )


def test_runtime_database_path_rejected():
    path = (
        Path.home()
        / "VYURAX"
        / "data"
        / "vyurax-runtime.sqlite3"
    )

    with pytest.raises(ValueError):
        LaboratoryThreatEvidenceStore(path)


def test_outside_laboratory_path_rejected():
    with pytest.raises(ValueError):
        LaboratoryThreatEvidenceStore(
            Path.home() / "threat-evidence.sqlite3"
        )


def test_wrong_database_filename_rejected(database_path):
    with pytest.raises(ValueError):
        LaboratoryThreatEvidenceStore(
            database_path.with_name("other.sqlite3")
        )


def test_public_directory_rejected(database_path):
    database_path.parent.chmod(0o755)

    with pytest.raises(ValueError):
        LaboratoryThreatEvidenceStore(
            database_path
        )


def test_database_symlink_rejected(database_path):
    target = database_path.parent / "target.sqlite3"
    target.write_bytes(b"test-only")

    database_path.symlink_to(target)

    with pytest.raises(ValueError):
        LaboratoryThreatEvidenceStore(
            database_path
        )

    assert target.read_bytes() == b"test-only"


def test_database_hardlink_rejected(database_path):
    target = database_path.parent / "target.sqlite3"

    target.write_bytes(b"test-only")
    target.chmod(0o600)

    os.link(target, database_path)

    with pytest.raises(ThreatEvidenceIntegrityError):
        LaboratoryThreatEvidenceStore(
            database_path
        )


def test_database_permissions_rejected(
    database_path, store
):
    database_path.chmod(0o644)

    with pytest.raises(ThreatEvidenceIntegrityError):
        store.count()


def test_database_replacement_detected(
    database_path, store
):
    old = database_path.with_suffix(".old")

    database_path.rename(old)
    database_path.write_bytes(b"replacement")
    database_path.chmod(0o600)

    with pytest.raises(ThreatEvidenceIntegrityError):
        store.count()


@pytest.mark.parametrize(
    "workers", [2, 4, 8]
)
def test_concurrent_identical_insertions(
    database_path, store, workers
):
    def insert(_):
        repository = LaboratoryThreatEvidenceStore(
            database_path
        )

        return repository.persist(
            **arguments()
        ).state

    with ThreadPoolExecutor(
        max_workers=workers
    ) as pool:
        states = list(pool.map(
            insert,
            range(workers),
        ))

    assert states.count(
        PersistenceState.INSERTED
    ) == 1

    assert states.count(
        PersistenceState.DUPLICATE
    ) == workers - 1

    assert store.count() == 1


def test_conflicting_transaction_preserves_original(store):
    first = store.persist(**arguments())

    with pytest.raises(ThreatEvidenceConflict):
        store.persist(**arguments(
            observation(destination_port=8443)
        ))

    again = store.persist(**arguments())

    assert again.state is PersistenceState.DUPLICATE
    assert again.record == first.record

    assert store.count() == 1


def test_failed_preparation_does_not_change_storage(store):
    first = store.persist(**arguments())

    with pytest.raises(ValueError):
        store.persist(**arguments(
            observation(record_digest="b" * 64),
            evidence=None,
        ))

    assert store.count() == 1

    assert (
        store.get(first.record.record_key)
        == first.record
    )


def test_no_operational_methods():
    for name in (
        "deliver",
        "dispatch",
        "enqueue",
        "apply_action",
        "block_host",
        "recover",
        "rotate",
        "remediate",
        "authorize",
        "modify_network",
        "set_component_status",
    ):
        assert not hasattr(
            LaboratoryThreatEvidenceStore,
            name,
        )
