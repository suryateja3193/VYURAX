"""Permanent authenticated, read-only ACRR API regression."""

import json

from pathlib import Path

import pytest

from fastapi.testclient import TestClient

from backend.app.core.acrr_monitoring import (
    ACRRMonitoringReader,
)

from backend.app.core.event_store import EventStore

from backend.app.core.monitoring_service import (
    MonitoringService,
)

from backend.app.main import create_app
from backend.app.runtime import create_runtime_app

from tests.test_monitoring_service import (
    FakeComponentManager,
    FakeASLFREngine,
    FakeRotationCoordinator,
    FakeCADREngine,
    FakeIntegrationEngine,
    FakeFirewallAuditStore,
)

from test_operation_ownership import (
    database,
    _evidence_persistence_inventory,
)

from test_verification_binding import binding_case

from test_approval_transactions import (
    prepared_approval_case,
    transaction_case,
    persist,
)

from test_quarantine_integration import integration_case
from test_orchestration_engine import engine_case

from test_orchestration_journal import (
    journal_case,
    execute,
)

from test_acrr_monitoring import (
    remediation_reader,
    fingerprint,
)


API_KEY = "synthetic-acrr-api-test-key"

ENDPOINT = "/api/v1/monitoring/acrr"

HEADERS = {"X-API-Key": API_KEY}

SOURCE_NAMES = {
    "remediations",
    "verification_evidence",
    "approvals",
    "ownership",
    "orchestration",
}


def service_for(reader=None):

    return MonitoringService(
        component_manager=FakeComponentManager(),
        aslfr_engine=FakeASLFREngine(),
        rotation_coordinator=FakeRotationCoordinator(),
        cadr_engine=FakeCADREngine(),
        integration_engine=FakeIntegrationEngine(),
        firewall_audit_store=FakeFirewallAuditStore(),
        acrr_reader=reader,
    )


def client_for(reader=None):

    app = create_app(
        monitoring_service=service_for(reader),
        monitoring_api_key=API_KEY,
    )

    return TestClient(app)


def assert_read_only_snapshot(snapshot):

    assert snapshot["read_only"] is True

    assert snapshot["operational_authorization"] is False

    assert snapshot["classification"] == (
        "HISTORICAL_MONITORING"
    )

    assert snapshot[
        "evidence_authentication_performed"
    ] is False

    assert snapshot[
        "approval_authentication_performed"
    ] is False

    assert set(snapshot["sources"]) == SOURCE_NAMES

    assert snapshot["total_sources"] == 5

    assert snapshot["available_sources"] == sum(
        item["status"] == "available"
        for item in snapshot["sources"].values()
    )


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"X-API-Key": "incorrect-key"},
    ],
)
def test_acrr_authentication_denied(headers):

    with client_for() as client:

        response = client.get(
            ENDPOINT,
            headers=headers,
        )

    assert response.status_code == 401

    assert response.headers["www-authenticate"] == "ApiKey"


def test_acrr_authentication_unconfigured(monkeypatch):

    monkeypatch.delenv(
        "VYURAX_MONITORING_API_KEY",
        raising=False,
    )

    app = create_app(
        monitoring_service=service_for(),
    )

    with TestClient(app) as client:

        response = client.get(
            ENDPOINT,
            headers=HEADERS,
        )

    assert response.status_code == 503


def test_acrr_monitoring_service_unconfigured():

    app = create_app(
        monitoring_api_key=API_KEY,
    )

    with TestClient(app) as client:

        response = client.get(
            ENDPOINT,
            headers=HEADERS,
        )

    assert response.status_code == 503

    assert response.json()["detail"] == (
        "Monitoring service is not configured."
    )


def test_acrr_reader_unconfigured():

    with client_for() as client:

        response = client.get(
            ENDPOINT,
            headers=HEADERS,
        )

    assert response.status_code == 200

    snapshot = response.json()

    assert_read_only_snapshot(snapshot)

    assert snapshot["available_sources"] == 0

    for source in snapshot["sources"].values():

        assert source == {
            "status": "unavailable",
            "data": None,
            "error": "ACRR_READER_NOT_CONFIGURED",
        }


@pytest.mark.parametrize(
    "method",
    ["POST", "PUT", "PATCH", "DELETE"],
)
def test_acrr_write_methods_denied(method):

    with client_for() as client:

        response = client.request(
            method,
            ENDPOINT,
            headers=HEADERS,
        )

    assert response.status_code == 405


def test_acrr_api_empty_database(tmp_path):

    store = EventStore(
        tmp_path / "empty-api.sqlite3"
    )

    before = fingerprint(store.database_path)

    with client_for(
        ACRRMonitoringReader(store)
    ) as client:

        response = client.get(
            ENDPOINT,
            headers=HEADERS,
        )

    assert response.status_code == 200

    snapshot = response.json()

    assert_read_only_snapshot(snapshot)

    assert snapshot["available_sources"] == 4

    assert snapshot["sources"]["remediations"][
        "data"
    ]["total"] == 0

    assert snapshot["sources"]["orchestration"] == {
        "status": "unavailable",
        "data": None,
        "error": "LABORATORY_JOURNAL_NOT_CONFIGURED",
    }

    assert fingerprint(store.database_path) == before


def test_acrr_api_populated_remediation(remediation_reader):

    case = remediation_reader

    before = _evidence_persistence_inventory(
        case["connection"]
    )

    digest = fingerprint(
        case["store"].database_path
    )

    with client_for(case["reader"]) as client:

        response = client.get(
            ENDPOINT,
            headers=HEADERS,
        )

    assert response.status_code == 200

    snapshot = response.json()

    assert_read_only_snapshot(snapshot)

    remediation = snapshot["sources"][
        "remediations"
    ]["data"]["records"][0]

    assert remediation["remediation_id"] == "retrieval-test"
    assert remediation["state"] == "PREPARED"
    assert remediation["lifecycle_sequence"] == 1

    ownership = snapshot["sources"][
        "ownership"
    ]["data"]

    assert ownership["unresolved_remediations"] == 1

    assert _evidence_persistence_inventory(
        case["connection"]
    ) == before

    assert fingerprint(
        case["store"].database_path
    ) == digest


def test_acrr_api_populated_evidence_and_approval(
    transaction_case,
):

    case = transaction_case
    connection = case["connection"]

    connection.execute("BEGIN IMMEDIATE")

    try:

        persist(case)
        connection.commit()

    except BaseException:

        connection.rollback()
        raise

    before = _evidence_persistence_inventory(
        connection
    )

    digest = fingerprint(
        case["store"].database_path
    )

    with client_for(
        ACRRMonitoringReader(case["store"])
    ) as client:

        response = client.get(
            ENDPOINT,
            headers=HEADERS,
        )

    assert response.status_code == 200

    snapshot = response.json()

    assert_read_only_snapshot(snapshot)

    sources = snapshot["sources"]

    evidence = sources[
        "verification_evidence"
    ]["data"]["records"]

    approvals = sources[
        "approvals"
    ]["data"]["records"]

    assert len(evidence) == 6
    assert len(approvals) == 1

    approval = case["approval"]

    assert approvals[0]["approval_id"] == (
        approval.approval_id
    )

    assert approvals[0]["disposition"] == "RECORDED"

    serialized = json.dumps(snapshot)

    assert approval.authorization_proof not in serialized
    assert approval.authorization_key_id not in serialized
    assert approval.operator_id not in serialized
    assert approval.reason not in serialized

    assert _evidence_persistence_inventory(
        connection
    ) == before

    assert fingerprint(
        case["store"].database_path
    ) == digest


def test_acrr_api_laboratory_orchestration(journal_case):

    case = journal_case

    result = execute(case)

    before = case["journal"].inventory()

    with client_for(
        ACRRMonitoringReader(case["store"], laboratory_root=Path(case["store"].database_path).parent)
    ) as client:

        response = client.get(
            ENDPOINT,
            headers=HEADERS,
        )

    assert response.status_code == 200

    snapshot = response.json()

    assert_read_only_snapshot(snapshot)

    source = snapshot["sources"]["orchestration"]

    assert source["status"] == "available"

    assert source["data"]["classification"] == (
        "CONTROLLED_LABORATORY"
    )

    record = source["data"]["records"][0]

    assert record["request_id"] == result.request_id
    assert record["state"] == "VALIDATED"
    assert record["mode"] == "SIMULATION"

    assert record["authorization_established"] is False

    assert "request_nonce" not in record
    assert "actor_id" not in record

    assert case["journal"].inventory() == before


def test_acrr_api_invalid_source(
    remediation_reader,
    monkeypatch,
):

    import backend.app.core.acrr_monitoring as monitoring

    monkeypatch.setattr(
        monitoring,
        "MAX_MONITORING_RECORDS",
        0,
    )

    with client_for(
        remediation_reader["reader"]
    ) as client:

        response = client.get(
            ENDPOINT,
            headers=HEADERS,
        )

    assert response.status_code == 200

    snapshot = response.json()

    assert_read_only_snapshot(snapshot)

    source = snapshot["sources"]["remediations"]

    assert source["status"] == "invalid"
    assert source["data"] is None


def test_acrr_api_missing_database(tmp_path):

    store = EventStore(
        tmp_path / "removed-api.sqlite3"
    )

    reader = ACRRMonitoringReader(store)

    path = Path(store.database_path)

    path.unlink()

    with client_for(reader) as client:

        response = client.get(
            ENDPOINT,
            headers=HEADERS,
        )

    assert response.status_code == 200

    snapshot = response.json()

    assert_read_only_snapshot(snapshot)

    assert snapshot["available_sources"] == 0
    assert not path.exists()


def test_acrr_api_reader_failure_sanitized(
    tmp_path,
    monkeypatch,
):

    store = EventStore(
        tmp_path / "error-api.sqlite3"
    )

    reader = ACRRMonitoringReader(store)

    def fail():

        raise RuntimeError(
            "PRIVATE_DATABASE_PATH_AND_SECRET"
        )

    monkeypatch.setattr(
        reader,
        "snapshot",
        fail,
    )

    with client_for(reader) as client:

        response = client.get(
            ENDPOINT,
            headers=HEADERS,
        )

    assert response.status_code == 200

    snapshot = response.json()

    assert_read_only_snapshot(snapshot)

    assert snapshot["available_sources"] == 0

    assert "PRIVATE_DATABASE_PATH_AND_SECRET" not in (
        response.text
    )

    assert {
        source["error"]
        for source in snapshot["sources"].values()
    } == {"ACRR_SNAPSHOT_UNAVAILABLE"}


def test_acrr_authentication_precedes_collection(
    tmp_path,
    monkeypatch,
):

    store = EventStore(
        tmp_path / "authentication-api.sqlite3"
    )

    reader = ACRRMonitoringReader(store)

    calls = []

    def collect():

        calls.append(True)

        raise AssertionError(
            "Unauthorized collection attempted."
        )

    monkeypatch.setattr(
        reader,
        "snapshot",
        collect,
    )

    with client_for(reader) as client:

        assert client.get(
            ENDPOINT
        ).status_code == 401

        assert client.get(
            ENDPOINT,
            headers={"X-API-Key": "incorrect"},
        ).status_code == 401

    assert calls == []


def test_acrr_api_no_store_cache_policy():

    with client_for() as client:

        response = client.get(
            ENDPOINT,
            headers=HEADERS,
        )

    assert response.status_code == 200

    assert response.headers["cache-control"] == "no-store"

    assert response.headers["pragma"] == "no-cache"


def test_acrr_legacy_health_contract_preserved(tmp_path):

    store = EventStore(
        tmp_path / "legacy-health.sqlite3"
    )

    with client_for(
        ACRRMonitoringReader(store)
    ) as client:

        health = client.get(
            "/api/v1/monitoring/health",
            headers=HEADERS,
        ).json()

        acrr = client.get(
            ENDPOINT,
            headers=HEADERS,
        ).json()

    assert health["status"] == "healthy"

    assert health["available_sources"] == 6
    assert health["total_sources"] == 6

    assert "acrr" not in health["sources"]

    assert acrr["available_sources"] == 4
    assert acrr["total_sources"] == 5


def test_acrr_legacy_overview_contract_preserved():

    with client_for() as client:

        response = client.get(
            "/api/v1/monitoring/overview",
            headers=HEADERS,
        )

    assert response.status_code == 200

    assert set(response.json()) == {
        "collected_at",
        "components",
        "formations",
        "aslfr",
        "cadr",
        "events",
        "firewall_audit",
    }


def test_acrr_invalid_reader_dependency_denied():

    with pytest.raises(
        ValueError,
        match="Invalid ACRR monitoring reader",
    ):

        service_for(object())


def test_acrr_openapi_get_only():

    application = create_app(
        monitoring_service=service_for(),
        monitoring_api_key=API_KEY,
    )

    route = application.openapi()["paths"][
        ENDPOINT
    ]

    assert set(route) == {"get"}

    parameters = route["get"]["parameters"]

    assert any(
        parameter["name"] == "X-API-Key"
        and parameter["in"] == "header"
        for parameter in parameters
    )


def test_acrr_runtime_shared_store(tmp_path):

    path = tmp_path / "runtime-api-test.sqlite3"

    application = create_runtime_app(
        database_path=path,
        event_shared_secret=b"x" * 32,
        monitoring_api_key=API_KEY,
    )

    assert not path.exists()

    with TestClient(application) as client:

        runtime = application.state.runtime

        service = runtime.monitoring_service

        assert type(service._acrr_reader) is (
            ACRRMonitoringReader
        )

        assert service._acrr_reader._store is (
            runtime.event_store
        )

        before = fingerprint(path)

        response = client.get(
            ENDPOINT,
            headers=HEADERS,
        )

        assert response.status_code == 200

        snapshot = response.json()

        assert_read_only_snapshot(snapshot)

        assert snapshot["available_sources"] == 4

        assert snapshot["sources"]["orchestration"][
            "status"
        ] == "unavailable"

        assert fingerprint(path) == before

        with service._acrr_reader._transaction() as connection:

            journal = connection.execute(
                """
                SELECT name FROM sqlite_master
                WHERE name = 'laboratory_orchestration_journal'
                """
            ).fetchone()

            assert journal is None

        health = client.get(
            "/api/v1/monitoring/health",
            headers=HEADERS,
        ).json()

        assert health["total_sources"] == 6

    assert application.state.runtime is None
    assert application.state.monitoring_service is None


def test_acrr_runtime_reader_failure_isolated(
    tmp_path,
    monkeypatch,
):

    import backend.app.runtime as runtime_module

    def unavailable(store):

        raise PermissionError(
            "Synthetic monitoring-reader unavailability"
        )

    monkeypatch.setattr(
        runtime_module,
        "ACRRMonitoringReader",
        unavailable,
    )

    application = create_runtime_app(
        database_path=tmp_path / "reader-unavailable.sqlite3",
        event_shared_secret=b"x" * 32,
        monitoring_api_key=API_KEY,
    )

    with TestClient(application) as client:

        response = client.get(
            ENDPOINT,
            headers=HEADERS,
        )

        assert response.status_code == 200

        assert_read_only_snapshot(response.json())

        assert response.json()["available_sources"] == 0

        health = client.get(
            "/api/v1/monitoring/health",
            headers=HEADERS,
        )

        assert health.status_code == 200

        assert health.json()["total_sources"] == 6
