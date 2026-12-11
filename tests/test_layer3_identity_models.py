"""Permanent Layer 3 domain contract regression coverage."""

from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone

import pytest

from backend.app.models.layer3_identity_models import (
    AccessRequest,
    AuthenticationEvidence,
    AuthorizationReference,
    EvidenceFreshness,
    EvidenceState,
    IdentityCategory,
    IdentityFormation,
    IdentityLifecycle,
    IdentityReference,
    LAYER3_COMPONENT_IDENTITIES,
    Layer3ComponentReference,
    MAX_EVIDENCE_AGE_SECONDS,
    ReferenceDecision,
    deny_reference,
)


NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


def identity(
    category=IdentityCategory.HUMAN,
    lifecycle=IdentityLifecycle.ACTIVE,
):
    return IdentityReference(
        "identity-1", category, lifecycle, "issuer-1"
    )


def freshness():
    return EvidenceFreshness(
        NOW, NOW + timedelta(seconds=60)
    )


def request():
    return AccessRequest(
        "request-1", identity(), "resource-1",
        "read", "policy-v1",
    )


@pytest.mark.parametrize("category", list(IdentityCategory))
@pytest.mark.parametrize("lifecycle", list(IdentityLifecycle))
def test_identity_categories_and_lifecycles(category, lifecycle):
    value = identity(category, lifecycle)

    assert value.category is category
    assert value.lifecycle is lifecycle


INVALID_IDENTIFIERS = [
    None, True, False, 0, 1, 1.5, b"abc",
    "", " ", " name", "name ", "a b",
    "a/b", "../name", ".name", "-name",
    "a\nb", "a\tb", "a\x00b",
    "a@b", "a*b", "a?b", "a" * 129,
    "用户", "é",
]


@pytest.mark.parametrize("bad", INVALID_IDENTIFIERS)
@pytest.mark.parametrize(
    "field", ["identity_id", "issuer_reference"]
)
def test_invalid_identity_identifier(field, bad):
    with pytest.raises(ValueError):
        replace(identity(), **{field: bad})


@pytest.mark.parametrize(
    "bad", ["HUMAN", "human", None, True, 1, IdentityLifecycle.ACTIVE]
)
def test_invalid_identity_category(bad):
    with pytest.raises(ValueError):
        identity(category=bad)


@pytest.mark.parametrize(
    "bad", ["ACTIVE", "active", None, False, 1, IdentityCategory.HUMAN]
)
def test_invalid_identity_lifecycle(bad):
    with pytest.raises(ValueError):
        identity(lifecycle=bad)


@pytest.mark.parametrize(
    "value", ["a", "A1", "a-b", "a_b", "a.b", "a:b", "a" * 128]
)
def test_valid_identifiers(value):
    assert replace(identity(), identity_id=value).identity_id == value


@pytest.mark.parametrize(
    "component_id", sorted(LAYER3_COMPONENT_IDENTITIES)
)
@pytest.mark.parametrize("generation", [0, 1, 2**63 - 1])
def test_component_identity(component_id, generation):
    formation = IdentityFormation(component_id.split("-")[1])

    component = Layer3ComponentReference(
        component_id, formation, generation
    )

    assert component.layer_id == 3
    assert component.generation == generation
    assert component.formation is formation


@pytest.mark.parametrize(
    "component_id",
    [
        "L2-PRIMARY-ACTIVE",
        "L4-PRIMARY-ACTIVE",
        "L3-PRIMARY-UNKNOWN",
        "L3-OTHER-ACTIVE",
        "L3-PRIMARY-ACTIVE-X",
        "l3-primary-active",
        "",
        None,
    ],
)
def test_invalid_component_identity(component_id):
    with pytest.raises(ValueError):
        Layer3ComponentReference(
            component_id, IdentityFormation.PRIMARY, 0
        )


@pytest.mark.parametrize(
    "component_id", sorted(LAYER3_COMPONENT_IDENTITIES)
)
def test_component_formation_mismatch(component_id):
    formation = (
        IdentityFormation.SECONDARY
        if "-PRIMARY-" in component_id
        else IdentityFormation.PRIMARY
    )

    with pytest.raises(ValueError):
        Layer3ComponentReference(component_id, formation, 0)


@pytest.mark.parametrize(
    "bad", [-1, 2**63, True, False, 1.5, "1", None]
)
def test_invalid_generation(bad):
    with pytest.raises(ValueError):
        Layer3ComponentReference(
            "L3-PRIMARY-ACTIVE",
            IdentityFormation.PRIMARY,
            bad,
        )


@pytest.mark.parametrize("bad", ["PRIMARY", None, True, 1])
def test_invalid_formation_type(bad):
    with pytest.raises(ValueError):
        Layer3ComponentReference(
            "L3-PRIMARY-ACTIVE", bad, 0
        )


@pytest.mark.parametrize(
    "offset,expected",
    [
        (-1, False),
        (0, True),
        (1, True),
        (59, True),
        (60, False),
        (61, False),
        (300, False),
    ],
)
def test_freshness_boundary(offset, expected):
    assert freshness().is_fresh_at(
        NOW + timedelta(seconds=offset)
    ) is expected


@pytest.mark.parametrize(
    "offset", [-1, 0, MAX_EVIDENCE_AGE_SECONDS + 1]
)
def test_invalid_freshness_interval(offset):
    with pytest.raises(ValueError):
        EvidenceFreshness(
            NOW, NOW + timedelta(seconds=offset)
        )


def test_maximum_freshness_interval():
    value = EvidenceFreshness(
        NOW, NOW + timedelta(seconds=MAX_EVIDENCE_AGE_SECONDS)
    )

    assert value.is_fresh_at(NOW)


@pytest.mark.parametrize(
    "bad",
    [
        None,
        True,
        "2026-01-01",
        datetime(2026, 1, 1),
        datetime(
            2026, 1, 1,
            tzinfo=timezone(timedelta(hours=5, minutes=30)),
        ),
    ],
)
def test_invalid_observation_timestamp(bad):
    with pytest.raises(ValueError):
        EvidenceFreshness(bad, NOW + timedelta(seconds=60))


@pytest.mark.parametrize(
    "bad", [None, True, "2026-01-01", datetime(2026, 1, 1)]
)
def test_invalid_evaluation_timestamp(bad):
    with pytest.raises(ValueError):
        freshness().is_fresh_at(bad)


@pytest.mark.parametrize("state", list(EvidenceState))
@pytest.mark.parametrize("lifecycle", list(IdentityLifecycle))
def test_evidence_cannot_establish_operational_authentication(
    state, lifecycle
):
    evidence = AuthenticationEvidence(
        "evidence-1",
        identity(lifecycle=lifecycle),
        "source-1",
        freshness(),
        state,
    )

    assert evidence.operationally_authenticated is False
    assert evidence.effective_state_at(NOW) is not EvidenceState.VERIFIED


@pytest.mark.parametrize(
    "state,offset,expected",
    [
        (EvidenceState.VERIFIED, -1, EvidenceState.UNVERIFIED),
        (EvidenceState.VERIFIED, 0, EvidenceState.UNVERIFIED),
        (EvidenceState.VERIFIED, 59, EvidenceState.UNVERIFIED),
        (EvidenceState.VERIFIED, 60, EvidenceState.EXPIRED),
        (EvidenceState.UNVERIFIED, 0, EvidenceState.UNVERIFIED),
        (EvidenceState.CONFLICTING, 0, EvidenceState.CONFLICTING),
        (EvidenceState.CONFLICTING, 60, EvidenceState.CONFLICTING),
        (EvidenceState.UNAVAILABLE, 0, EvidenceState.UNAVAILABLE),
        (EvidenceState.UNAVAILABLE, 60, EvidenceState.UNAVAILABLE),
    ],
)
def test_effective_evidence_state(state, offset, expected):
    evidence = AuthenticationEvidence(
        "evidence-1", identity(), "source-1", freshness(), state
    )

    assert evidence.effective_state_at(
        NOW + timedelta(seconds=offset)
    ) is expected


@pytest.mark.parametrize(
    "field,bad",
    [
        ("evidence_id", ""),
        ("source_reference", " "),
        ("identity", "identity-1"),
        ("identity", None),
        ("freshness", None),
        ("freshness", NOW),
        ("reported_state", "VERIFIED"),
        ("reported_state", True),
    ],
)
def test_invalid_authentication_evidence(field, bad):
    evidence = AuthenticationEvidence(
        "evidence-1",
        identity(),
        "source-1",
        freshness(),
        EvidenceState.UNVERIFIED,
    )

    with pytest.raises(ValueError):
        replace(evidence, **{field: bad})


@pytest.mark.parametrize("bad", INVALID_IDENTIFIERS)
@pytest.mark.parametrize(
    "field",
    ["request_id", "resource_id", "action", "policy_version"],
)
def test_invalid_access_request_identifier(field, bad):
    with pytest.raises(ValueError):
        replace(request(), **{field: bad})


@pytest.mark.parametrize("bad", [None, True, 1, "identity-1"])
def test_invalid_access_subject(bad):
    with pytest.raises(ValueError):
        replace(request(), subject=bad)


@pytest.mark.parametrize("category", list(IdentityCategory))
@pytest.mark.parametrize("lifecycle", list(IdentityLifecycle))
def test_every_identity_category_denied_by_default(category, lifecycle):
    value = replace(
        request(),
        subject=identity(category, lifecycle),
    )

    decision = deny_reference(value)

    assert decision.decision is ReferenceDecision.DENY
    assert decision.operational_execution_authorized is False
    assert decision.human_review_required is True


@pytest.mark.parametrize(
    "bad", ["ALLOW", "DENY", "PERMIT", True, False, None, 1]
)
def test_reject_forged_authorization_decision(bad):
    with pytest.raises(ValueError):
        AuthorizationReference(request(), bad)


@pytest.mark.parametrize("bad", ["", " ", None, True, "a" * 129])
def test_invalid_authorization_reason(bad):
    with pytest.raises(ValueError):
        AuthorizationReference(request(), reason_code=bad)


@pytest.mark.parametrize("bad", [None, True, "request-1"])
def test_invalid_authorization_request(bad):
    with pytest.raises(ValueError):
        deny_reference(bad)


@pytest.mark.parametrize(
    "factory,field,value",
    [
        (identity, "identity_id", "changed"),
        (freshness, "observed_at", NOW),
        (request, "resource_id", "changed"),
        (
            lambda: deny_reference(request()),
            "reason_code", "changed",
        ),
        (
            lambda: Layer3ComponentReference(
                "L3-PRIMARY-ACTIVE",
                IdentityFormation.PRIMARY,
                0,
            ),
            "generation", 1,
        ),
        (
            lambda: AuthenticationEvidence(
                "evidence-1", identity(), "source-1",
                freshness(), EvidenceState.UNVERIFIED,
            ),
            "evidence_id", "changed",
        ),
    ],
)
def test_reference_models_are_immutable(factory, field, value):
    with pytest.raises(FrozenInstanceError):
        setattr(factory(), field, value)


def test_exact_component_inventory():
    assert LAYER3_COMPONENT_IDENTITIES == {
        "L3-PRIMARY-ACTIVE",
        "L3-PRIMARY-STANDBY",
        "L3-SECONDARY-ACTIVE",
        "L3-SECONDARY-STANDBY",
    }


def test_reported_evidence_is_not_authenticated():
    evidence = AuthenticationEvidence(
        "evidence-1", identity(), "source-1",
        freshness(), EvidenceState.VERIFIED,
    )

    assert evidence.reported_state is EvidenceState.VERIFIED
    assert evidence.effective_state_at(NOW) is EvidenceState.UNVERIFIED
    assert not evidence.operationally_authenticated


def test_reference_decision_has_no_allow_variant():
    assert list(ReferenceDecision) == [ReferenceDecision.DENY]


def test_component_suffix_does_not_expose_operational_role():
    component = Layer3ComponentReference(
        "L3-PRIMARY-ACTIVE", IdentityFormation.PRIMARY, 1
    )

    assert not hasattr(component, "operational_role")


def test_reference_models_have_no_credential_fields():
    from dataclasses import fields

    for model in (
        IdentityReference,
        AuthenticationEvidence,
        AccessRequest,
        AuthorizationReference,
    ):
        names = {field.name for field in fields(model)}

        assert names.isdisjoint({
            "password", "secret", "token", "credential",
            "private_key", "api_key",
        })
