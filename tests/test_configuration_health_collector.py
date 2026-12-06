"""Permanent configuration collector regression tests."""

from datetime import datetime, timezone, timedelta
import hashlib
import os

import pytest

from backend.app.core.configuration_health_collector import (
    ConfigurationHealthCollector,
    MAX_CONFIGURATION_BYTES,
)
from backend.app.core.configuration_health import (
    ConfigurationHealthEvaluator,
)
from backend.app.models.health_models import HealthState

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)

DATA = b"laboratory configuration\n"
DIGEST = hashlib.sha256(DATA).hexdigest()


@pytest.fixture
def configuration(tmp_path):
    path = tmp_path / "configuration.conf"
    path.write_bytes(DATA)
    path.chmod(0o600)
    return path


def collector(path, **changes):
    values = {
        "expected_digest": DIGEST,
        "expected_uid": os.getuid(),
    }

    values.update(changes)

    return ConfigurationHealthCollector(path, **values)


def collect(path, **changes):
    return collector(path).collect(
        observed_at=NOW,
        **changes,
    )


def evaluate(evidence):
    return ConfigurationHealthEvaluator.evaluate(
        evidence,
        component_id="L1-PRIMARY-ACTIVE",
        observer_id="laboratory-observer",
    )


def test_valid_configuration(configuration):
    item = collect(configuration, schema_valid=True)

    assert item.configuration_readable is True
    assert item.observed_digest == DIGEST
    assert item.permissions_verified is True
    assert evaluate(item).state is HealthState.HEALTHY


def test_schema_not_implicitly_verified(configuration):
    item = collect(configuration)

    assert item.schema_valid is None
    assert evaluate(item).state is HealthState.INDETERMINATE


def test_invalid_schema(configuration):
    item = collect(configuration, schema_valid=False)

    assert evaluate(item).state is HealthState.DEGRADED


def test_modified_configuration(configuration):
    configuration.write_bytes(b"modified configuration")

    item = collect(configuration, schema_valid=True)

    assert item.observed_digest != DIGEST
    assert evaluate(item).state is HealthState.DEGRADED


def test_missing_file(tmp_path):
    item = collect(tmp_path / "missing.conf")

    assert item.configuration_readable is False
    assert item.observed_digest is None
    assert item.permissions_verified is None
    assert evaluate(item).state is HealthState.UNAVAILABLE


@pytest.mark.parametrize(
    "mode", [0o620, 0o602, 0o666, 0o777]
)
def test_forbidden_mode_bits(configuration, mode):
    configuration.chmod(mode)

    item = collect(configuration, schema_valid=True)

    assert item.permissions_verified is False
    assert evaluate(item).state is HealthState.DEGRADED


@pytest.mark.parametrize(
    "mode", [0o400, 0o600, 0o640, 0o644]
)
def test_approved_mode_bits(configuration, mode):
    configuration.chmod(mode)

    assert collect(configuration).permissions_verified is True


def test_unknown_expected_owner(configuration):
    item = collector(
        configuration,
        expected_uid=None,
    ).collect(observed_at=NOW, schema_valid=True)

    assert item.permissions_verified is None
    assert evaluate(item).state is HealthState.INDETERMINATE


def test_incorrect_expected_owner(configuration):
    item = collector(
        configuration,
        expected_uid=os.getuid() + 1,
    ).collect(observed_at=NOW)

    assert item.permissions_verified is False


def test_stricter_permission_policy(configuration):
    configuration.chmod(0o640)

    item = collector(
        configuration,
        forbidden_mode_bits=0o077,
    ).collect(observed_at=NOW)

    assert item.permissions_verified is False


def test_symbolic_link_rejected(configuration, tmp_path):
    alias = tmp_path / "alias.conf"
    alias.symlink_to(configuration)

    assert collect(alias).configuration_readable is False


def test_hard_link_rejected(configuration, tmp_path):
    alias = tmp_path / "alias.conf"
    os.link(configuration, alias)

    assert collect(alias).configuration_readable is False
    assert collect(configuration).configuration_readable is False


def test_directory_rejected(tmp_path):
    assert collect(tmp_path).configuration_readable is False


def test_fifo_rejected(tmp_path):
    path = tmp_path / "fifo"
    os.mkfifo(path)

    assert collect(path).configuration_readable is False


def test_size_limit(configuration):
    item = collector(
        configuration,
        max_bytes=len(DATA) - 1,
    ).collect(observed_at=NOW)

    assert item.configuration_readable is False
    assert item.observed_digest is None


def test_exact_size_boundary(configuration):
    item = collector(
        configuration,
        max_bytes=len(DATA),
    ).collect(observed_at=NOW)

    assert item.observed_digest == DIGEST


def test_empty_configuration(tmp_path):
    path = tmp_path / "empty.conf"
    path.touch()
    path.chmod(0o600)

    item = collector(
        path,
        expected_digest=hashlib.sha256(b"").hexdigest(),
    ).collect(observed_at=NOW)

    assert item.configuration_readable is True
    assert item.schema_valid is None
    assert evaluate(item).state is HealthState.INDETERMINATE


@pytest.mark.parametrize(
    "value",
    [None, True, 1, "", "a" * 63, "a" * 65, "A" * 64, "g" * 64],
)
def test_invalid_expected_digest(configuration, value):
    with pytest.raises(ValueError):
        collector(configuration, expected_digest=value)


@pytest.mark.parametrize(
    "value",
    [True, -1, "1000", [], 1.5],
)
def test_invalid_expected_owner(configuration, value):
    with pytest.raises(ValueError):
        collector(configuration, expected_uid=value)


@pytest.mark.parametrize(
    "value",
    [True, None, -1, "022", 0o10000],
)
def test_invalid_mode_policy(configuration, value):
    with pytest.raises(ValueError):
        collector(configuration, forbidden_mode_bits=value)


@pytest.mark.parametrize(
    "value",
    [True, None, 0, -1, "100", MAX_CONFIGURATION_BYTES + 1],
)
def test_invalid_size_limit(configuration, value):
    with pytest.raises(ValueError):
        collector(configuration, max_bytes=value)


@pytest.mark.parametrize(
    "path",
    ["configuration.conf", "../configuration.conf", "/tmp/../file"],
)
def test_invalid_paths(path):
    with pytest.raises(ValueError):
        collector(path)


@pytest.mark.parametrize(
    "value",
    [None, True, "now", datetime(2026, 1, 1)],
)
def test_invalid_timestamp(configuration, value):
    with pytest.raises(ValueError):
        collector(configuration).collect(observed_at=value)


@pytest.mark.parametrize(
    "value", [0, 1, "true", [], {}]
)
def test_invalid_schema_evidence(configuration, value):
    with pytest.raises(ValueError):
        collect(configuration, schema_valid=value)


def test_timezone_normalization(configuration):
    offset = timezone(timedelta(hours=5, minutes=30))

    item = collector(configuration).collect(
        observed_at=NOW.astimezone(offset)
    )

    assert item.observed_at == NOW
    assert item.observed_at.tzinfo is timezone.utc


def test_collection_preserves_configuration(configuration):
    before = configuration.stat()

    collect(configuration)

    after = configuration.stat()

    assert configuration.read_bytes() == DATA
    assert after.st_mode == before.st_mode
    assert after.st_uid == before.st_uid
    assert after.st_mtime_ns == before.st_mtime_ns


def test_no_operational_authority():
    for name in (
        "execute", "repair", "modify_configuration",
        "change_permissions", "set_component_status",
    ):
        assert not hasattr(ConfigurationHealthCollector, name)
