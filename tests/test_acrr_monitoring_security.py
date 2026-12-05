"""Security boundaries for read-only ACRR monitoring."""

import hashlib
import os
from pathlib import Path

import pytest

from backend.app.core.acrr_monitoring import ACRRMonitoringReader
from backend.app.core.event_store import EventStore
from backend.app.core.monitoring_service import MonitoringService
from backend.app.core.orchestration_journal import (
    LaboratoryOrchestrationJournal,
)


def fingerprint(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


@pytest.fixture
def laboratory_store(tmp_path):
    store = EventStore(tmp_path / "laboratory.sqlite3")
    LaboratoryOrchestrationJournal(
        store,
        laboratory_root=tmp_path,
        initialize=True,
    )
    return store


def test_existing_journal_does_not_enable_monitoring(laboratory_store):
    before = fingerprint(laboratory_store.database_path)

    result = ACRRMonitoringReader(
        laboratory_store
    ).snapshot()["sources"]["orchestration"]

    assert result == {
        "status": "unavailable",
        "data": None,
        "error": "LABORATORY_JOURNAL_NOT_CONFIGURED",
    }

    assert fingerprint(laboratory_store.database_path) == before


def test_disabled_monitoring_does_not_call_collector(
    laboratory_store,
    monkeypatch,
):
    reader = ACRRMonitoringReader(laboratory_store)

    def forbidden(connection):
        pytest.fail("Disabled laboratory collector was called")

    monkeypatch.setattr(reader, "_collect_orchestration", forbidden)

    assert reader.snapshot()["sources"]["orchestration"][
        "status"
    ] == "unavailable"


def test_explicit_laboratory_monitoring_is_read_only(
    laboratory_store,
    monkeypatch,
):
    path = Path(laboratory_store.database_path)
    before = fingerprint(path)

    def forbidden(*args, **kwargs):
        pytest.fail("Write-capable journal constructor invoked")

    monkeypatch.setattr(
        LaboratoryOrchestrationJournal,
        "__init__",
        forbidden,
    )

    reader = ACRRMonitoringReader(
        laboratory_store,
        laboratory_root=path.parent,
    )

    source = reader.snapshot()["sources"]["orchestration"]

    assert source["status"] == "available"
    assert source["data"]["total"] == 0
    assert source["data"]["classification"] == "CONTROLLED_LABORATORY"
    assert fingerprint(path) == before


def test_explicit_missing_journal_does_not_initialize(tmp_path):
    path = tmp_path / "missing-journal.sqlite3"
    store = EventStore(path)
    before = fingerprint(path)

    reader = ACRRMonitoringReader(
        store,
        laboratory_root=tmp_path,
    )

    source = reader.snapshot()["sources"]["orchestration"]

    assert source["status"] == "unavailable"
    assert source["data"] is None
    assert fingerprint(path) == before

    with reader._transaction() as connection:
        assert connection.execute(
            "SELECT name FROM sqlite_master "
            "WHERE name = 'laboratory_orchestration_journal'"
        ).fetchone() is None


@pytest.mark.parametrize(
    "configuration",
    [
        "relative",
        "wrong-parent",
        "missing",
        "file",
        "symlink",
    ],
)
def test_invalid_laboratory_root_denied(
    laboratory_store,
    tmp_path,
    configuration,
):
    path = Path(laboratory_store.database_path)
    before = fingerprint(path)

    if configuration == "relative":
        root = Path("relative-laboratory")
    elif configuration == "wrong-parent":
        root = tmp_path / "other"
        root.mkdir()
    elif configuration == "missing":
        root = tmp_path / "missing"
    elif configuration == "file":
        root = tmp_path / "file"
        root.write_text("not a directory")
    else:
        root = tmp_path / "alias"
        root.symlink_to(tmp_path, target_is_directory=True)

    with pytest.raises((ValueError, OSError)):
        ACRRMonitoringReader(
            laboratory_store,
            laboratory_root=root,
        )

    assert fingerprint(path) == before


def test_protected_runtime_database_name_denied(tmp_path):
    path = tmp_path / "vyurax-runtime.sqlite3"
    store = EventStore(path)
    before = fingerprint(path)

    with pytest.raises(PermissionError):
        ACRRMonitoringReader(
            store,
            laboratory_root=tmp_path,
        )

    assert fingerprint(path) == before


def test_existing_hardlink_denied(laboratory_store, tmp_path):
    path = Path(laboratory_store.database_path)
    alias = tmp_path / "alias.sqlite3"
    os.link(path, alias)

    before = fingerprint(path)

    with pytest.raises(PermissionError):
        ACRRMonitoringReader(
            laboratory_store,
            laboratory_root=tmp_path,
        )

    assert fingerprint(path) == before


def test_new_hardlink_disables_laboratory_collection(
    laboratory_store,
    tmp_path,
):
    path = Path(laboratory_store.database_path)

    reader = ACRRMonitoringReader(
        laboratory_store,
        laboratory_root=tmp_path,
    )

    os.link(path, tmp_path / "alias.sqlite3")

    before = fingerprint(path)

    snapshot = reader.snapshot()
    source = snapshot["sources"]["orchestration"]

    assert source["status"] == "unavailable"
    assert source["data"] is None
    assert source["error"] == "LABORATORY_IDENTITY_UNAVAILABLE"
    assert snapshot["available_sources"] == 4
    assert fingerprint(path) == before


@pytest.mark.parametrize(
    "exception",
    [RuntimeError, ValueError, PermissionError, OSError],
)
def test_legacy_monitoring_error_does_not_disclose_secret(exception):
    secret = "PRIVATE_MONITORING_SECRET_14E"

    def fail():
        raise exception(secret)

    result = MonitoringService._source_result(
        "security-test",
        fail,
    )

    assert result["available"] is False
    assert result["data"] is None
    assert result["error"] == "MONITORING_SOURCE_UNAVAILABLE"
    assert secret not in str(result)


@pytest.mark.parametrize(
    "contract",
    [
        "function acrrValidSourceData(name, data)",
        "!acrrValidSourceData(name, source.data)",
        "records.length > specification.maximum",
        "data[specification.total] !== records.length",
        "!acrrRecordIdentity(records, specification.identity)",
        "record.authentication_established === false",
        "record.authorization_established === false",
        'record.mode === "SIMULATION"',
        'data.classification === "HISTORICAL_METADATA"',
        'data.classification === "HISTORICAL_OWNERSHIP"',
        'data.classification === "CONTROLLED_LABORATORY"',
        "source.data !== null",
    ],
)
def test_dashboard_response_security_contract(contract):
    dashboard = (
        Path(__file__).resolve().parents[1]
        / "frontend"
        / "index.html"
    ).read_text()

    assert contract in dashboard


# Shared monitoring route security regression.

from fastapi import FastAPI
from fastapi.testclient import TestClient

from backend.app.api.monitoring import router as monitoring_router


SECURITY_TEST_KEY = "synthetic-monitoring-security-test-key"

MONITORING_ENDPOINTS = (
    "health",
    "overview",
    "components",
    "formations",
    "aslfr",
    "cadr",
    "events",
    "audit",
    "acrr",
)


@pytest.fixture
def security_api(tmp_path):
    from backend.app.runtime import create_runtime_app

    return create_runtime_app(
        database_path=tmp_path / "api-security.sqlite3",
        event_shared_secret=b"x" * 32,
        monitoring_api_key=SECURITY_TEST_KEY,
    )


def assert_no_monitoring_cache(response):
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"
    assert response.headers["expires"] == "0"


@pytest.mark.parametrize("endpoint", MONITORING_ENDPOINTS)
def test_monitoring_authenticated_response_not_cacheable(
    security_api,
    endpoint,
):
    with TestClient(security_api) as client:
        response = client.get(
            f"/api/v1/monitoring/{endpoint}",
            headers={"X-API-Key": SECURITY_TEST_KEY},
        )

    assert response.status_code == 200
    assert_no_monitoring_cache(response)


@pytest.mark.parametrize("endpoint", MONITORING_ENDPOINTS)
@pytest.mark.parametrize(
    "headers",
    [
        [],
        [("X-API-Key", "incorrect-synthetic-key")],
        [
            ("X-API-Key", SECURITY_TEST_KEY),
            ("X-API-Key", SECURITY_TEST_KEY),
        ],
        [
            ("X-API-Key", SECURITY_TEST_KEY),
            ("X-API-Key", "incorrect-synthetic-key"),
        ],
        [
            ("X-API-Key", "incorrect-synthetic-key"),
            ("X-API-Key", SECURITY_TEST_KEY),
        ],
        [
            ("X-API-Key", SECURITY_TEST_KEY),
            ("x-api-key", SECURITY_TEST_KEY),
        ],
    ],
    ids=[
        "missing",
        "incorrect",
        "duplicate-identical",
        "valid-then-invalid",
        "invalid-then-valid",
        "duplicate-case-insensitive",
    ],
)
def test_monitoring_invalid_credentials_not_cacheable(
    security_api,
    endpoint,
    headers,
):
    with TestClient(security_api) as client:
        response = client.get(
            f"/api/v1/monitoring/{endpoint}",
            headers=headers,
        )

    assert response.status_code == 401
    assert_no_monitoring_cache(response)
    assert response.headers["www-authenticate"] == "ApiKey"
    assert SECURITY_TEST_KEY not in response.text
    assert "incorrect-synthetic-key" not in response.text


@pytest.mark.parametrize("endpoint", MONITORING_ENDPOINTS)
def test_monitoring_unconfigured_authentication_not_cacheable(
    endpoint,
):
    app = FastAPI()
    app.include_router(monitoring_router)

    with TestClient(app) as client:
        response = client.get(
            f"/api/v1/monitoring/{endpoint}",
            headers={"X-API-Key": SECURITY_TEST_KEY},
        )

    assert response.status_code == 503
    assert_no_monitoring_cache(response)
    assert SECURITY_TEST_KEY not in response.text


@pytest.mark.parametrize("endpoint", MONITORING_ENDPOINTS)
def test_monitoring_unconfigured_service_not_cacheable(
    endpoint,
):
    app = FastAPI()

    app.state.monitoring_api_key = SECURITY_TEST_KEY

    app.include_router(monitoring_router)

    with TestClient(app) as client:
        response = client.get(
            f"/api/v1/monitoring/{endpoint}",
            headers={"X-API-Key": SECURITY_TEST_KEY},
        )

    assert response.status_code == 503
    assert_no_monitoring_cache(response)
    assert SECURITY_TEST_KEY not in response.text
