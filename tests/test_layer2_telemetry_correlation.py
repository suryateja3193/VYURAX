"""Cross-contract offline telemetry correlation regression."""

from dataclasses import FrozenInstanceError, replace
from datetime import timedelta
from itertools import product

import pytest

from backend.app.core.layer2_zones import Formation

from backend.app.core.layer2_membership import (
    MembershipVerificationState as Verification,
    ZoneMembership,
)

from backend.app.core.layer2_topology import (
    TopologyObservation,
)

from backend.app.core.layer2_telemetry import (
    TelemetryCategory as Category,
    TelemetrySeverity as Severity,
    TelemetrySourceKind as SourceKind,
)

from backend.app.core.layer2_telemetry_correlation import (
    TelemetryCorrelationReference,
    TelemetryCorrelationState as State,
    correlate_telemetry,
)

from test_layer2_telemetry import (
    NOW,
    source,
    event,
    reference,
)

from test_layer2_telemetry_ingestion import (
    payload,
    encoded,
)


MISSING = object()


def fixture(
    formation=Formation.PRIMARY,
    role="ACTIVE",
    zone=1,
    kind=SourceKind.SYNTHETIC_FIXTURE,
):
    origin = source(
        formation=formation,
        role=role,
        zone=zone,
        kind=kind,
    )

    record = event(source=origin)

    topology = TopologyObservation(
        topology_id="topology-one",
        topology_revision=2,
        formation=formation,
        zone_id=origin.zone_id,
        resource_id="resource-one",
        resource_type="INTERFACE",
        component_binding=origin.component_id,
        namespace_reference="namespace-one",
        interface_reference="interface-one",
        network_address_reference="address-one",
        policy_reference="policy-one",
        ownership_reference="ownership-one",
        observation_reference="topology-evidence-one",
        observed_at=NOW,
        verification_state=Verification.VERIFIED,
        execution_authorized=False,
    )

    membership = ZoneMembership(
        membership_id="membership-one",
        resource_id=topology.resource_id,
        formation=formation,
        zone_id=origin.zone_id,
        component_id=origin.component_id,
        binding_reference="binding-one",
        policy_revision=2,
        observed_at=NOW,
        evidence_reference="membership-evidence-one",
        verification_state=Verification.VERIFIED,
        membership_generation=2,
        execution_authorized=False,
    )

    expected = TelemetryCorrelationReference(
        correlation_id="correlation-one",
        correlation_revision=2,
        telemetry_reference=reference(record),
        expected_topology=topology,
        expected_membership_id=membership.membership_id,
        expected_membership_binding=membership.binding_reference,
        expected_membership_generation=2,
        expected_policy_revision=2,
        expected_membership_evidence_reference=(
            membership.evidence_reference
        ),
    )

    return record, topology, membership, expected


def assess(
    record=MISSING,
    topology=MISSING,
    membership=MISSING,
    expected=MISSING,
    raw=MISSING,
    **changes,
):
    base = fixture()

    record = base[0] if record is MISSING else record
    topology = base[1] if topology is MISSING else topology
    membership = base[2] if membership is MISSING else membership
    expected = base[3] if expected is MISSING else expected

    if raw is MISSING:
        raw = encoded(payload(record))

    options = {
        "reference": expected,
        "topology": topology,
        "membership": membership,
        "evaluated_at": NOW,
        "maximum_age": timedelta(seconds=60),
    }

    options.update(changes)

    return correlate_telemetry(raw, **options)


def denied(result):
    for field in (
        "execution_authorized",
        "communication_authorized",
        "collection_authorized",
        "persistence_authorized",
        "source_authenticated",
        "live_telemetry_verified",
        "live_topology_verified",
        "live_resource_ownership_verified",
        "automatic_recovery_authorized",
        "automatic_failover_authorized",
        "threat_confirmed",
    ):
        assert getattr(result, field) is False

    if result.state is not State.CURRENT_REFERENCE:
        assert result.resource_id is None


def test_current_reference():
    result = assess()

    assert result.state is State.CURRENT_REFERENCE
    assert result.resource_id == "resource-one"
    assert result.correlation_id == "correlation-one"
    assert result.correlation_revision == 2
    assert result.topology is not None

    denied(result)


@pytest.mark.parametrize("formation", tuple(Formation))
@pytest.mark.parametrize("role", ("ACTIVE", "STANDBY"))
@pytest.mark.parametrize("zone", tuple(range(1, 7)))
@pytest.mark.parametrize("kind", tuple(SourceKind))
def test_all_formation_component_zone_bindings(
    formation, role, zone, kind,
):
    record, topology, membership, expected = fixture(
        formation, role, zone, kind,
    )

    result = assess(
        record, topology, membership, expected,
    )

    assert result.state is State.CURRENT_REFERENCE
    assert result.resource_id == topology.resource_id

    denied(result)


@pytest.mark.parametrize(
    "category,severity",
    tuple(product(Category, Severity)),
)
def test_category_severity_correlation(category, severity):
    record, topology, membership, expected = fixture()

    record = replace(
        record,
        category=category,
        severity=severity,
    )

    expected = replace(
        expected,
        telemetry_reference=reference(record),
    )

    result = assess(
        record, topology, membership, expected,
    )

    assert result.state is State.CURRENT_REFERENCE

    denied(result)


@pytest.mark.parametrize(
    "telemetry_state,topology_state,membership_state",
    tuple(product(Verification, repeat=3)),
)
def test_complete_verification_state_precedence(
    telemetry_state,
    topology_state,
    membership_state,
):
    record, topology, membership, expected = fixture()

    supplied = (
        telemetry_state,
        topology_state,
        membership_state,
    )

    result = assess(
        replace(record, verification_state=telemetry_state),
        replace(topology, verification_state=topology_state),
        replace(membership, verification_state=membership_state),
        expected,
    )

    if Verification.REJECTED in supplied:
        required = State.REJECTED

    elif Verification.CONFLICTING in supplied:
        required = State.CONFLICTING

    elif Verification.STALE in supplied:
        required = State.STALE

    elif any(
        state is not Verification.VERIFIED
        for state in supplied
    ):
        required = State.INSUFFICIENT_EVIDENCE

    else:
        required = State.CURRENT_REFERENCE

    assert result.state is required

    denied(result)


@pytest.mark.parametrize(
    "topology_revision,membership_generation,policy_revision",
    tuple(product((1, 2, 3), repeat=3)),
)
def test_resource_revision_precedence(
    topology_revision,
    membership_generation,
    policy_revision,
):
    record, topology, membership, expected = fixture()

    supplied = (
        topology_revision,
        membership_generation,
        policy_revision,
    )

    result = assess(
        record,
        replace(
            topology,
            topology_revision=topology_revision,
        ),
        replace(
            membership,
            membership_generation=membership_generation,
            policy_revision=policy_revision,
        ),
        expected,
    )

    if 3 in supplied:
        required = State.CONFLICTING

    elif 1 in supplied:
        required = State.STALE

    else:
        required = State.CURRENT_REFERENCE

    assert result.state is required

    denied(result)


@pytest.mark.parametrize("field", (
    "topology",
    "membership",
    "both",
))
def test_missing_resource_evidence(field):
    record, topology, membership, expected = fixture()

    result = assess(
        record,
        None if field in {"topology", "both"} else topology,
        None if field in {"membership", "both"} else membership,
        expected,
    )

    assert result.state is State.INSUFFICIENT_EVIDENCE

    denied(result)


@pytest.mark.parametrize("field", (
    "topology",
    "membership",
))
@pytest.mark.parametrize("state", (
    Verification.REJECTED,
    Verification.CONFLICTING,
    Verification.STALE,
))
def test_missing_evidence_cannot_hide_explicit_failure(field, state):
    record, topology, membership, expected = fixture()

    result = assess(
        record,
        replace(topology, verification_state=state)
        if field == "topology" else None,
        replace(membership, verification_state=state)
        if field == "membership" else None,
        expected,
    )

    assert result.state.value == state.value

    denied(result)


@pytest.mark.parametrize("field", (
    "topology",
    "membership",
))
@pytest.mark.parametrize("seconds", (1, 59, 60, 61, 3600))
def test_resource_evidence_freshness(field, seconds):
    record, topology, membership, expected = fixture()

    observed = NOW-timedelta(seconds=seconds)

    result = assess(
        record,
        replace(topology, observed_at=observed)
        if field == "topology" else topology,
        replace(membership, observed_at=observed)
        if field == "membership" else membership,
        expected,
    )

    assert result.state is (
        State.CURRENT_REFERENCE
        if seconds <= 60 else State.STALE
    )

    denied(result)


@pytest.mark.parametrize("field", (
    "topology",
    "membership",
))
@pytest.mark.parametrize("seconds", (1, 30, 60))
def test_future_resource_evidence_rejected(field, seconds):
    record, topology, membership, expected = fixture()

    observed = NOW+timedelta(seconds=seconds)

    result = assess(
        record,
        replace(topology, observed_at=observed)
        if field == "topology" else topology,
        replace(membership, observed_at=observed)
        if field == "membership" else membership,
        expected,
    )

    assert result.state is State.REJECTED

    denied(result)


@pytest.mark.parametrize("field", (
    "topology",
    "membership",
    "both",
))
def test_resource_evidence_postdating_event_is_insufficient(field):
    record, topology, membership, expected = fixture()

    earlier = NOW-timedelta(seconds=30)

    record = replace(
        record,
        observed_at=earlier,
    )

    result = assess(
        record,
        topology
        if field in {"topology", "both"}
        else replace(topology, observed_at=earlier),
        membership
        if field in {"membership", "both"}
        else replace(membership, observed_at=earlier),
        expected,
    )

    assert result.state is State.INSUFFICIENT_EVIDENCE

    denied(result)


@pytest.mark.parametrize("field,value", (
    ("membership_id", "other-membership"),
    ("resource_id", "other-resource"),
    ("binding_reference", "other-binding"),
    ("evidence_reference", "other-evidence"),
    ("zone_id", "L2-PRIMARY-Z02"),
    ("component_id", "L2-PRIMARY-STANDBY"),
))
def test_membership_binding_mismatch(field, value):
    record, topology, membership, expected = fixture()

    result = assess(
        record,
        topology,
        replace(membership, **{field: value}),
        expected,
    )

    assert result.state is State.CONFLICTING

    denied(result)


@pytest.mark.parametrize("field,value", (
    ("topology_id", "other-topology"),
    ("resource_id", "other-resource"),
    ("zone_id", "L2-PRIMARY-Z02"),
    ("component_binding", "L2-PRIMARY-STANDBY"),
    ("namespace_reference", "other-namespace"),
    ("interface_reference", "other-interface"),
    ("network_address_reference", "other-address"),
    ("ownership_reference", "other-owner"),
    ("policy_reference", "other-policy"),
    ("observation_reference", "other-observation"),
))
def test_topology_binding_mismatch(field, value):
    record, topology, membership, expected = fixture()

    result = assess(
        record,
        replace(topology, **{field: value}),
        membership,
        expected,
    )

    assert result.state is State.CONFLICTING

    denied(result)


@pytest.mark.parametrize("formation", tuple(Formation))
@pytest.mark.parametrize("zone", tuple(range(1, 7)))
@pytest.mark.parametrize("role", ("ACTIVE", "STANDBY"))
def test_cross_formation_resource_reassignment(
    formation,
    zone,
    role,
):
    other = next(
        item for item in Formation
        if item is not formation
    )

    record, topology, membership, expected = fixture(
        formation,
        role,
        zone,
    )

    _, wrong_topology, wrong_membership, _ = fixture(
        other,
        role,
        zone,
    )

    result = assess(
        record,
        wrong_topology,
        wrong_membership,
        expected,
    )

    assert result.state is State.CONFLICTING

    denied(result)


@pytest.mark.parametrize("field,value", (
    ("zone_id", "L2-PRIMARY-Z02"),
    ("component_binding", "L2-PRIMARY-STANDBY"),
))
def test_internally_inconsistent_reference_rejected(field, value):
    record, topology, membership, expected = fixture()

    with pytest.raises(ValueError):
        replace(
            expected,
            expected_topology=replace(
                topology,
                **{field: value},
            ),
        )


@pytest.mark.parametrize("value", (
    True, None, 0, 1, "False", [], {},
))
def test_reference_authority_injection(value):
    expected = fixture()[3]

    with pytest.raises(ValueError):
        replace(
            expected,
            execution_authorized=value,
        )


@pytest.mark.parametrize("field", (
    "correlation_id",
    "expected_membership_id",
    "expected_membership_binding",
    "expected_membership_evidence_reference",
))
@pytest.mark.parametrize("value", (
    "", " ", "a"*257, "\x00", "\n", "é",
    None, True, 1, [], {},
))
def test_invalid_correlation_references(field, value):
    expected = fixture()[3]

    with pytest.raises((TypeError, ValueError)):
        replace(expected, **{field: value})


@pytest.mark.parametrize("field", (
    "correlation_revision",
    "expected_membership_generation",
    "expected_policy_revision",
))
@pytest.mark.parametrize("value", (
    0, -1, True, False, 1.0,
    "2", None, 2**63, [], {},
))
def test_invalid_correlation_counters(field, value):
    expected = fixture()[3]

    with pytest.raises((TypeError, ValueError)):
        replace(expected, **{field: value})


@pytest.mark.parametrize("value", (1, 2**63-1))
def test_correlation_revision_boundaries(value):
    record, topology, membership, expected = fixture()

    result = assess(
        record,
        topology,
        membership,
        replace(expected, correlation_revision=value),
    )

    assert result.state is State.CURRENT_REFERENCE
    assert result.correlation_revision == value

    denied(result)


@pytest.mark.parametrize("raw", (
    b"",
    b"{",
    b"[]",
    b'{"x":1,"x":2}',
    b"\xff",
    b"["*33+b"]"*33,
    b" "*32769,
))
def test_invalid_ingestion_blocks_correlation(raw):
    result = assess(raw=raw)

    assert result.state is State.REJECTED
    assert result.ingestion.normalization.event is None

    denied(result)


@pytest.mark.parametrize("value", (
    True, None, 0, 1, "False", [], {},
))
def test_raw_authority_injection_blocks_correlation(value):
    data = payload()

    data["execution_authorized"] = value

    result = assess(raw=encoded(data))

    assert result.state is State.REJECTED

    denied(result)


@pytest.mark.parametrize("field", (
    "source_id",
    "stream_id",
))
def test_unexpected_telemetry_source_rejected(field):
    data = payload()

    data["source"][field] = "unexpected-identity"

    result = assess(raw=encoded(data))

    assert result.state is State.REJECTED

    denied(result)


@pytest.mark.parametrize("field", (
    "topology",
    "membership",
    "expected",
))
@pytest.mark.parametrize("value", (
    True, 1, [], {}, "invalid",
))
def test_invalid_contract_types(field, value):
    with pytest.raises(TypeError):
        assess(**{field: value})


@pytest.mark.parametrize("age", (
    timedelta(0),
    timedelta(seconds=-1),
    timedelta(days=2),
))
def test_invalid_freshness_policy(age):
    with pytest.raises(ValueError):
        assess(maximum_age=age)


def test_naive_evaluation_time():
    with pytest.raises(ValueError):
        assess(evaluated_at=NOW.replace(tzinfo=None))


def test_reference_immutable():
    expected = fixture()[3]

    with pytest.raises(FrozenInstanceError):
        expected.correlation_revision = 3


def test_result_immutable():
    result = assess()

    with pytest.raises(FrozenInstanceError):
        result.resource_id = "other-resource"


def test_current_correlation_does_not_confirm_critical_threat():
    record, topology, membership, expected = fixture()

    record = replace(
        record,
        category=Category.INTRUSION_ALERT,
        severity=Severity.CRITICAL,
    )

    expected = replace(
        expected,
        telemetry_reference=reference(record),
    )

    result = assess(
        record,
        topology,
        membership,
        expected,
    )

    assert result.state is State.CURRENT_REFERENCE

    denied(result)


def test_default_deny_reference_preserved():
    from backend.app.core.layer2_zones import (
        DEFAULT_DENY_MATRIX,
        ReferenceDecision,
    )

    result = assess()

    assert result.state is State.CURRENT_REFERENCE
    assert len(DEFAULT_DENY_MATRIX) == 144

    for entry in DEFAULT_DENY_MATRIX.values():
        assert getattr(entry, "decision", entry) is (
            ReferenceDecision.DENY
        )

    denied(result)


@pytest.mark.parametrize("topology_state", (
    Verification.STALE,
    Verification.CONFLICTING,
    Verification.UNKNOWN,
    Verification.UNVERIFIED,
))
@pytest.mark.parametrize("membership_state", (
    Verification.REJECTED,
    Verification.CONFLICTING,
))
def test_independent_membership_failure_preservation(
    topology_state, membership_state,
):
    record, topology, membership, expected = fixture()

    result = assess(
        record,
        replace(topology, verification_state=topology_state),
        replace(membership, verification_state=membership_state),
        expected,
    )

    assert result.state.value == membership_state.value
    assert result.membership is not None
    assert result.membership.state.value == membership_state.value

    assert (
        f"MEMBERSHIP_DECLARED_{membership_state.value}"
        in result.reason_codes
    )

    denied(result)


@pytest.mark.parametrize("topology_state", (
    Verification.STALE,
    Verification.UNKNOWN,
    Verification.UNVERIFIED,
    Verification.VERIFIED,
))
@pytest.mark.parametrize("field,value", (
    ("membership_generation", 3),
    ("policy_revision", 3),
    ("binding_reference", "independent-binding-conflict"),
))
def test_membership_conflict_not_masked_by_topology(
    topology_state, field, value,
):
    record, topology, membership, expected = fixture()

    result = assess(
        record,
        replace(
            topology,
            topology_revision=1,
            verification_state=topology_state,
        ),
        replace(membership, **{field: value}),
        expected,
    )

    assert result.state is State.CONFLICTING
    assert result.membership is not None
    assert result.membership.state.value == "CONFLICTING"

    denied(result)


@pytest.mark.parametrize("field,value,required", (
    ("membership_generation", 3, State.CONFLICTING),
    ("policy_revision", 3, State.CONFLICTING),
    ("membership_generation", 1, State.STALE),
    ("policy_revision", 1, State.STALE),
    ("binding_reference", "wrong-binding", State.CONFLICTING),
))
def test_membership_failure_without_topology(
    field, value, required,
):
    record, topology, membership, expected = fixture()

    result = assess(
        record,
        None,
        replace(membership, **{field: value}),
        expected,
    )

    assert result.state is required
    assert result.membership is not None
    assert result.topology is None

    denied(result)


@pytest.mark.parametrize("field,value,required", (
    ("topology_revision", 3, State.CONFLICTING),
    ("topology_revision", 1, State.STALE),
    ("topology_id", "wrong-topology", State.CONFLICTING),
    ("policy_reference", "wrong-policy", State.CONFLICTING),
    ("ownership_reference", "wrong-owner", State.CONFLICTING),
    ("namespace_reference", "wrong-namespace", State.CONFLICTING),
    ("interface_reference", "wrong-interface", State.CONFLICTING),
    ("observation_reference", "wrong-observation", State.CONFLICTING),
))
def test_topology_failure_without_membership(
    field, value, required,
):
    record, topology, membership, expected = fixture()

    result = assess(
        record,
        replace(topology, **{field: value}),
        None,
        expected,
    )

    assert result.state is required
    assert result.membership is None

    denied(result)


def test_independent_current_membership_assessment_retained():
    result = assess()

    assert result.state is State.CURRENT_REFERENCE
    assert result.membership is not None
    assert result.membership.state.value == "CURRENT_REFERENCE"
    assert result.membership.execution_authorized is False
    assert result.membership.communication_authorized is False

    denied(result)


def test_topology_rejection_overrides_membership_conflict():
    record, topology, membership, expected = fixture()

    result = assess(
        record,
        replace(topology, verification_state=Verification.REJECTED),
        replace(membership, membership_generation=3),
        expected,
    )

    assert result.state is State.REJECTED
    assert result.membership.state.value == "CONFLICTING"

    denied(result)


def test_membership_rejection_overrides_telemetry_conflict():
    record, topology, membership, expected = fixture()

    result = assess(
        replace(record, sequence=3),
        replace(topology, topology_revision=1),
        replace(membership, verification_state=Verification.REJECTED),
        expected,
    )

    assert result.state is State.REJECTED
    assert result.membership.state.value == "REJECTED"

    denied(result)
