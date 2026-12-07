"""Permanent tests for non-executing ACRR evidence contracts."""

from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone

import pytest

from backend.app.core.acrr_remediation_evidence import (
    MAX_EVIDENCE_AGE,
    MAX_GENERATION,
    REQUIRED_ASSERTIONS,
    RemediationOperationalEvidence,
    RemediationEligibilityAssessment,
    RemediationEligibilityService,
    RemediationEligibilityState,
    remediation_record_fingerprint,
    _validate_age,
)

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)

DIGEST_FIELDS = (
    "remediation_record_id",
    "component_fingerprint",
    "active_component_fingerprint",
    "configuration_digest",
    "policy_reference_digest",
    "health_assessment_id",
    "record_digest",
)

AUTHORITY_FIELDS = (
    "operational_evidence_authenticated",
    "operational_remediation_eligibility_established",
    "durable_ownership_verified",
    "durable_strategy_revision_verified",
    "remediation_authorized",
    "automatic_remediation_authorized",
    "reintegration_authorized",
    "component_mutation_authorized",
    "trust_restoration_authorized",
)


def make_evidence():
    return RemediationOperationalEvidence(
        remediation_record_id="a" * 64,
        component_fingerprint="b" * 64,
        active_component_fingerprint="c" * 64,
        strategy_generation=3,
        configuration_digest="d" * 64,
        policy_reference_digest="e" * 64,
        health_assessment_id="f" * 64,
        observer_id="laboratory-observer",
        observed_at=NOW,
        record_digest="0" * 64,
        **{name: True for name in REQUIRED_ASSERTIONS},
    )


@pytest.mark.parametrize("field", DIGEST_FIELDS)
@pytest.mark.parametrize(
    "invalid",
    ["", "A" * 64, "g" * 64, "a" * 63, "a" * 65, None, 1],
)
def test_invalid_digest_rejected(field, invalid):
    with pytest.raises((ValueError, TypeError)):
        replace(make_evidence(), **{field: invalid})


@pytest.mark.parametrize("field", DIGEST_FIELDS)
def test_digest_fields_bind_identity(field):
    original = make_evidence()
    changed = replace(original, **{field: "9" * 64})
    assert original.evidence_id != changed.evidence_id


@pytest.mark.parametrize("field", REQUIRED_ASSERTIONS)
@pytest.mark.parametrize("invalid", [0, 1, "", "true", [], {}])
def test_invalid_assertion_rejected(field, invalid):
    with pytest.raises(TypeError):
        replace(make_evidence(), **{field: invalid})


@pytest.mark.parametrize("field", REQUIRED_ASSERTIONS)
@pytest.mark.parametrize("value", [True, False, None])
def test_tristate_assertions(field, value):
    evidence = replace(make_evidence(), **{field: value})
    assert getattr(evidence, field) is value
    assert evidence.payload()[field] is value


@pytest.mark.parametrize("field", REQUIRED_ASSERTIONS)
def test_assertion_identity_binding(field):
    original = make_evidence()
    assert replace(
        original, **{field: False}
    ).evidence_id != original.evidence_id
    assert replace(
        original, **{field: None}
    ).evidence_id != original.evidence_id


@pytest.mark.parametrize(
    "invalid",
    [-1, MAX_GENERATION + 1, True, False, 1.5, "1", None],
)
def test_invalid_generation_rejected(invalid):
    with pytest.raises((TypeError, ValueError)):
        replace(make_evidence(), strategy_generation=invalid)


@pytest.mark.parametrize("generation", [0, 1, MAX_GENERATION])
def test_generation_boundaries(generation):
    assert replace(
        make_evidence(),
        strategy_generation=generation,
    ).strategy_generation == generation


@pytest.mark.parametrize(
    "invalid",
    [
        timedelta(0),
        timedelta(seconds=-1),
        MAX_EVIDENCE_AGE + timedelta(microseconds=1),
        None,
        1,
        True,
    ],
)
def test_invalid_evidence_age(invalid):
    with pytest.raises((ValueError, TypeError)):
        _validate_age(invalid)


@pytest.mark.parametrize(
    "valid",
    [timedelta(microseconds=1), MAX_EVIDENCE_AGE],
)
def test_valid_age_boundaries(valid):
    _validate_age(valid)


@pytest.mark.parametrize(
    "invalid",
    ["", " ", "\n", None, 123, "x" * 257],
)
def test_invalid_observer_identifier(invalid):
    with pytest.raises((ValueError, TypeError)):
        replace(make_evidence(), observer_id=invalid)


@pytest.mark.parametrize(
    "invalid",
    [datetime(2026, 1, 1), None, "2026-01-01", 1],
)
def test_invalid_timestamp(invalid):
    with pytest.raises((ValueError, TypeError)):
        replace(make_evidence(), observed_at=invalid)


def test_timestamp_normalization():
    original = make_evidence()
    equivalent = replace(
        original,
        observed_at=NOW.astimezone(
            timezone(timedelta(hours=5, minutes=30))
        ),
    )
    assert equivalent.observed_at == original.observed_at
    assert equivalent.evidence_id == original.evidence_id


def test_observation_timestamp_binds_identity():
    original = make_evidence()
    assert replace(
        original,
        observed_at=NOW + timedelta(seconds=1),
    ).evidence_id != original.evidence_id


def test_observer_binds_identity():
    original = make_evidence()
    assert replace(
        original,
        observer_id="another-observer",
    ).evidence_id != original.evidence_id


def test_generation_binds_identity():
    original = make_evidence()
    assert replace(
        original,
        strategy_generation=4,
    ).evidence_id != original.evidence_id


def test_frozen_evidence():
    evidence = make_evidence()
    with pytest.raises(FrozenInstanceError):
        evidence.observer_id = "changed"


def test_deterministic_evidence_identity():
    assert make_evidence().evidence_id == make_evidence().evidence_id


def test_payload_is_detached():
    evidence = make_evidence()
    payload = evidence.payload()
    payload["observer_id"] = "changed"
    assert evidence.observer_id == "laboratory-observer"


@pytest.mark.parametrize(
    "state", tuple(RemediationEligibilityState)
)
@pytest.mark.parametrize("authority", AUTHORITY_FIELDS)
def test_no_authority_from_assessment_state(state, authority):
    assessment = RemediationEligibilityAssessment(
        state=state,
        remediation_record_id="a" * 64,
        component_fingerprint="b" * 64,
        active_component_fingerprint="c" * 64,
        evidence_id="d" * 64,
        health_assessment_id="e" * 64,
        strategy_generation=3,
        configuration_digest="f" * 64,
        policy_reference_digest="0" * 64,
        expected_observer_id="laboratory-observer",
        evaluated_at=NOW,
        max_age=MAX_EVIDENCE_AGE,
        evidence_valid_until=None,
        reasons=(),
    )

    assert getattr(assessment, authority) is False


@pytest.mark.parametrize("invalid", [None, {}, 1, "record"])
def test_invalid_remediation_record_rejected(invalid):
    with pytest.raises(TypeError):
        remediation_record_fingerprint(invalid)


@pytest.mark.parametrize("invalid", [None, {}, 1, "record"])
def test_service_rejects_invalid_record(invalid):
    with pytest.raises(TypeError):
        RemediationEligibilityService.assess(
            invalid, None, None, None, None,
            expected_strategy_generation=3,
            expected_configuration_digest="a" * 64,
            expected_policy_reference_digest="b" * 64,
            expected_policy_version="laboratory-policy",
            expected_observer_id="laboratory-observer",
            evaluated_at=NOW,
            max_age=MAX_EVIDENCE_AGE,
        )
