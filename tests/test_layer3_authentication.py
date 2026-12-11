"""Permanent Layer 3 authentication reference regression."""

from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone
from itertools import permutations, product

import pytest

from backend.app.models.layer3_identity_models import (
    AuthenticationEvidence,
    EvidenceFreshness,
    EvidenceState,
    IdentityCategory,
    IdentityLifecycle as L,
    IdentityReference,
)

from backend.app.core.layer3_identity_inventory import (
    IdentityInventory,
    IdentityKey,
)

from backend.app.core.layer3_authentication import (
    AuthenticationEvaluation,
    AuthenticationFactor as F,
    AuthenticationOutcome as O,
    AuthenticationPolicy,
    AuthenticationReason as R,
    AuthenticationRequest,
    FactorObservation,
    MAX_OBSERVATIONS,
    MAX_POLICY_SOURCES,
    evaluate_authentication,
)


NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
KEY = IdentityKey("issuer-1", "identity-1")


def make_inventory(category=IdentityCategory.HUMAN, lifecycle=L.ACTIVE):
    inventory = IdentityInventory()

    def arguments():
        return {
            "expected_revision": inventory.revision,
            "occurred_at": NOW,
            "actor_reference": "actor-1",
            "reason_reference": "reason-1",
        }

    identity = IdentityReference(
        KEY.identity_id,
        category,
        L.ENROLLED,
        KEY.issuer_reference,
    )

    inventory = inventory.register(
        identity, **arguments()
    ).inventory

    paths = {
        L.ENROLLED: [],
        L.VERIFIED: [L.VERIFIED],
        L.ACTIVE: [L.VERIFIED, L.ACTIVE],
        L.SUSPENDED: [L.VERIFIED, L.ACTIVE, L.SUSPENDED],
        L.REVOKED: [L.REVOKED],
        L.EXPIRED: [L.VERIFIED, L.EXPIRED],
        L.RETIRED: [L.RETIRED],
    }

    for target in paths[lifecycle]:
        inventory = inventory.transition(
            KEY, target, **arguments()
        ).inventory

    return inventory


def policy(minimum=2, age=300):
    return AuthenticationPolicy(
        "policy-1",
        frozenset({"source-1", "source-2"}),
        minimum,
        age,
    )


def observation(
    inventory,
    factor=F.KNOWLEDGE,
    evidence_id="evidence-1",
    source="source-1",
    state=EvidenceState.VERIFIED,
    offset=0,
    lifetime=60,
):
    observed = NOW+timedelta(seconds=offset)

    return FactorObservation(
        factor,
        AuthenticationEvidence(
            evidence_id,
            inventory.get(KEY).identity,
            source,
            EvidenceFreshness(
                observed,
                observed+timedelta(seconds=lifetime),
            ),
            state,
        ),
    )


_DEFAULT_OBSERVATIONS = object()


def request(inventory, observations=_DEFAULT_OBSERVATIONS, offset=1):
    if observations is _DEFAULT_OBSERVATIONS:
        observations = (
            observation(inventory),
            observation(
                inventory,
                F.POSSESSION,
                "evidence-2",
                "source-2",
            ),
        )

    return AuthenticationRequest(
        "request-1",
        KEY,
        "policy-1",
        inventory.revision,
        NOW+timedelta(seconds=offset),
        observations,
    )


def assert_no_authority(result):
    assert result.operationally_authenticated is False
    assert result.provenance_authenticated is False
    assert result.multifactor_authentication_verified is False
    assert result.access_granted is False
    assert result.operational_execution_authorized is False
    assert result.human_review_required is True


def assert_denied(result, reason):
    assert result.outcome is O.DENIED
    assert result.reason is reason
    assert result.distinct_reported_factors == 0
    assert_no_authority(result)


@pytest.mark.parametrize("category", list(IdentityCategory))
@pytest.mark.parametrize("lifecycle", list(L))
def test_identity_category_and_lifecycle(category, lifecycle):
    inventory = make_inventory(category, lifecycle)

    result = evaluate_authentication(
        request(inventory), inventory, policy()
    )

    if lifecycle is L.ACTIVE:
        assert result.outcome is O.REFERENCE_CONSISTENT
        assert result.reason is R.REFERENCE_ONLY
        assert result.distinct_reported_factors == 2
    else:
        assert_denied(result, R.IDENTITY_INACTIVE)

    assert_no_authority(result)


@pytest.mark.parametrize(
    "first,second", list(product(F, repeat=2))
)
@pytest.mark.parametrize("minimum", [1, 2, 3])
def test_factor_requirements(first, second, minimum):
    inventory = make_inventory()

    observations = (
        observation(inventory, first),
        observation(
            inventory, second, "evidence-2", "source-2"
        ),
    )

    result = evaluate_authentication(
        request(inventory, observations),
        inventory,
        policy(minimum),
    )

    distinct = len({first, second})

    if distinct < minimum:
        assert_denied(result, R.INSUFFICIENT_FACTORS)
    else:
        assert result.outcome is O.REFERENCE_CONSISTENT
        assert result.distinct_reported_factors == distinct
        assert_no_authority(result)


@pytest.mark.parametrize("ordering", list(permutations(F)))
def test_three_distinct_reported_factors(ordering):
    inventory = make_inventory()

    observations = tuple(
        observation(inventory, factor, f"evidence-{index}")
        for index, factor in enumerate(ordering)
    )

    result = evaluate_authentication(
        request(inventory, observations),
        inventory,
        policy(3),
    )

    assert result.outcome is O.REFERENCE_CONSISTENT
    assert result.distinct_reported_factors == 3
    assert_no_authority(result)


@pytest.mark.parametrize(
    "state,reason",
    [
        (EvidenceState.UNVERIFIED, R.EVIDENCE_UNVERIFIED),
        (EvidenceState.EXPIRED, R.EVIDENCE_EXPIRED),
        (EvidenceState.CONFLICTING, R.EVIDENCE_CONFLICTING),
        (EvidenceState.UNAVAILABLE, R.EVIDENCE_UNAVAILABLE),
    ],
)
@pytest.mark.parametrize("position", [0, 1])
def test_nonverified_evidence_blocks_evaluation(
    state, reason, position
):
    inventory = make_inventory()
    original = request(inventory)
    observations = list(original.observations)
    item = observations[position]

    observations[position] = replace(
        item,
        evidence=replace(item.evidence, reported_state=state),
    )

    result = evaluate_authentication(
        replace(original, observations=tuple(observations)),
        inventory,
        policy(),
    )

    assert_denied(result, reason)


@pytest.mark.parametrize(
    "offset,lifetime,evaluated,maximum_age,expected",
    [
        (2, 60, 1, 300, R.EVIDENCE_FUTURE),
        (0, 60, 60, 300, R.EVIDENCE_EXPIRED),
        (0, 60, 61, 300, R.EVIDENCE_EXPIRED),
        (0, 60, 59, 300, R.REFERENCE_ONLY),
        (0, 60, 0, 300, R.REFERENCE_ONLY),
        (0, 300, 30, 30, R.EVIDENCE_TOO_OLD),
        (0, 300, 29, 30, R.REFERENCE_ONLY),
        (-1, 60, 1, 300, R.EVIDENCE_PRECEDES_IDENTITY_UPDATE),
        (0, 300, 299, 300, R.REFERENCE_ONLY),
        (0, 300, 300, 300, R.EVIDENCE_EXPIRED),
    ],
)
def test_authentication_time_boundaries(
    offset, lifetime, evaluated, maximum_age, expected
):
    inventory = make_inventory()

    evidence = observation(
        inventory,
        offset=offset,
        lifetime=lifetime,
    )

    result = evaluate_authentication(
        request(inventory, (evidence,), evaluated),
        inventory,
        policy(1, maximum_age),
    )

    if expected is R.REFERENCE_ONLY:
        assert result.reason is expected
        assert result.outcome is O.REFERENCE_CONSISTENT
        assert_no_authority(result)
    else:
        assert_denied(result, expected)


@pytest.mark.parametrize("offset", [-1, 1, 5])
def test_stale_inventory_revision(offset):
    inventory = make_inventory()

    result = evaluate_authentication(
        replace(
            request(inventory),
            expected_inventory_revision=inventory.revision+offset,
        ),
        inventory,
        policy(),
    )

    assert_denied(result, R.INVENTORY_REVISION_MISMATCH)


def test_inventory_future_event():
    inventory = make_inventory()

    result = evaluate_authentication(
        request(inventory, offset=-1),
        inventory,
        policy(),
    )

    assert_denied(result, R.INVENTORY_TIME_INVALID)


@pytest.mark.parametrize(
    "key",
    [
        IdentityKey("issuer-2", "identity-1"),
        IdentityKey("issuer-1", "identity-2"),
    ],
)
def test_unknown_identity(key):
    inventory = make_inventory()

    result = evaluate_authentication(
        replace(request(inventory), subject=key),
        inventory,
        policy(),
    )

    assert_denied(result, R.IDENTITY_UNKNOWN)


def test_missing_evidence():
    inventory = make_inventory()

    assert_denied(
        evaluate_authentication(
            request(inventory, ()), inventory, policy()
        ),
        R.NO_EVIDENCE,
    )


@pytest.mark.parametrize("factor", list(F))
def test_duplicate_evidence_cannot_inflate_factors(factor):
    inventory = make_inventory()
    first = observation(inventory)
    second = replace(first, factor=factor)

    assert_denied(
        evaluate_authentication(
            request(inventory, (first, second)),
            inventory,
            policy(),
        ),
        R.DUPLICATE_EVIDENCE,
    )


@pytest.mark.parametrize(
    "field,value",
    [
        ("identity_id", "other-identity"),
        ("issuer_reference", "other-issuer"),
    ],
)
def test_evidence_identity_binding(field, value):
    inventory = make_inventory()
    item = observation(inventory)

    forged = replace(
        item,
        evidence=replace(
            item.evidence,
            identity=replace(
                item.evidence.identity, **{field: value}
            ),
        ),
    )

    assert_denied(
        evaluate_authentication(
            request(inventory, (forged,)),
            inventory,
            policy(1),
        ),
        R.IDENTITY_MISMATCH,
    )


@pytest.mark.parametrize(
    "field,value",
    [
        ("category", IdentityCategory.PRIVILEGED),
        ("category", IdentityCategory.EMERGENCY),
        ("lifecycle", L.SUSPENDED),
        ("lifecycle", L.REVOKED),
        ("lifecycle", L.ENROLLED),
    ],
)
def test_identity_state_mismatch(field, value):
    inventory = make_inventory()
    item = observation(inventory)

    changed = replace(
        item,
        evidence=replace(
            item.evidence,
            identity=replace(
                item.evidence.identity, **{field: value}
            ),
        ),
    )

    assert_denied(
        evaluate_authentication(
            request(inventory, (changed,)),
            inventory,
            policy(1),
        ),
        R.IDENTITY_STATE_MISMATCH,
    )


@pytest.mark.parametrize(
    "source",
    ["unknown-source", "source-3", "SOURCE-1", "issuer-1"],
)
def test_unconfigured_evidence_source(source):
    inventory = make_inventory()

    result = evaluate_authentication(
        request(
            inventory,
            (observation(inventory, source=source),),
        ),
        inventory,
        policy(1),
    )

    assert_denied(result, R.SOURCE_NOT_ALLOWED)


def test_configured_source_does_not_authenticate_provenance():
    inventory = make_inventory()
    item = observation(inventory)

    result = evaluate_authentication(
        request(inventory, (item,)),
        inventory,
        policy(1),
    )

    assert item.provenance_authenticated is False
    assert result.outcome is O.REFERENCE_CONSISTENT
    assert item.evidence.operationally_authenticated is False

    assert (
        item.evidence.effective_state_at(NOW)
        is EvidenceState.UNVERIFIED
    )

    assert_no_authority(result)


def test_identity_update_invalidates_earlier_evidence():
    inventory = make_inventory()
    original = request(inventory)

    for target, seconds in (
        (L.SUSPENDED, 10),
        (L.ACTIVE, 20),
    ):
        inventory = inventory.transition(
            KEY,
            target,
            expected_revision=inventory.revision,
            occurred_at=NOW+timedelta(seconds=seconds),
            actor_reference="actor-1",
            reason_reference="reason-1",
        ).inventory

    changed = replace(
        original,
        expected_inventory_revision=inventory.revision,
        evaluated_at=NOW+timedelta(seconds=21),
    )

    assert_denied(
        evaluate_authentication(changed, inventory, policy()),
        R.EVIDENCE_PRECEDES_IDENTITY_UPDATE,
    )


@pytest.mark.parametrize(
    "bad", [0, -1, 4, True, False, None, "2", 2.0]
)
def test_invalid_factor_threshold(bad):
    with pytest.raises(ValueError):
        policy(bad)


@pytest.mark.parametrize(
    "bad", [0, -1, 301, True, False, None, "60", 60.0]
)
def test_invalid_age_threshold(bad):
    with pytest.raises(ValueError):
        policy(age=bad)


@pytest.mark.parametrize(
    "bad",
    [
        None,
        True,
        "source-1",
        ["source-1"],
        {"source-1"},
        frozenset(),
        frozenset({""}),
        frozenset({True}),
        frozenset({"a/b"}),
        frozenset(
            f"source-{i}"
            for i in range(MAX_POLICY_SOURCES+1)
        ),
    ],
)
def test_invalid_source_inventory(bad):
    with pytest.raises(ValueError):
        AuthenticationPolicy("policy-1", bad)


def test_maximum_source_inventory():
    value = AuthenticationPolicy(
        "policy-1",
        frozenset(
            f"source-{i}" for i in range(MAX_POLICY_SOURCES)
        ),
    )

    assert len(value.allowed_source_references) == MAX_POLICY_SOURCES


@pytest.mark.parametrize(
    "bad", [None, True, 1, "KNOWLEDGE", "POSSESSION"]
)
def test_invalid_factor_type(bad):
    inventory = make_inventory()

    with pytest.raises(ValueError):
        replace(observation(inventory), factor=bad)


@pytest.mark.parametrize(
    "bad", [None, True, 1, "evidence-1", {}]
)
def test_invalid_evidence_type(bad):
    inventory = make_inventory()

    with pytest.raises(ValueError):
        replace(observation(inventory), evidence=bad)


@pytest.mark.parametrize(
    "bad",
    [None, True, [], {}, "observations", (None,), (True,)],
)
def test_invalid_observation_container(bad):
    with pytest.raises(ValueError):
        request(make_inventory(), bad)


def test_observation_capacity():
    inventory = make_inventory()

    items = tuple(
        observation(
            inventory,
            evidence_id=f"evidence-{index}",
        )
        for index in range(MAX_OBSERVATIONS)
    )

    assert len(request(inventory, items).observations) == MAX_OBSERVATIONS

    with pytest.raises(ValueError):
        request(inventory, (*items, items[0]))


@pytest.mark.parametrize(
    "field,value",
    [
        ("request_id", ""),
        ("request_id", "a/b"),
        ("request_id", None),
        ("policy_id", ""),
        ("policy_id", True),
        ("subject", None),
        ("subject", "identity-1"),
        ("expected_inventory_revision", -1),
        ("expected_inventory_revision", True),
        ("expected_inventory_revision", "3"),
        ("expected_inventory_revision", 2**63),
        ("evaluated_at", None),
        ("evaluated_at", datetime(2026, 1, 1)),
        (
            "evaluated_at",
            datetime(
                2026, 1, 1,
                tzinfo=timezone(timedelta(hours=5)),
            ),
        ),
    ],
)
def test_invalid_request_fields(field, value):
    with pytest.raises(ValueError):
        replace(request(make_inventory()), **{field: value})


def test_policy_mismatch_rejected():
    inventory = make_inventory()

    with pytest.raises(ValueError):
        evaluate_authentication(
            replace(request(inventory), policy_id="other-policy"),
            inventory,
            policy(),
        )


@pytest.mark.parametrize("position", [0, 1, 2])
@pytest.mark.parametrize("bad", [None, True, {}, "invalid"])
def test_invalid_evaluator_arguments(position, bad):
    inventory = make_inventory()
    arguments = [request(inventory), inventory, policy()]
    arguments[position] = bad

    with pytest.raises(ValueError):
        evaluate_authentication(*arguments)


def test_deterministic_observation_order():
    inventory = make_inventory()
    original = request(inventory)

    first = evaluate_authentication(
        original, inventory, policy()
    )

    second = evaluate_authentication(
        replace(
            original,
            observations=tuple(reversed(original.observations)),
        ),
        inventory,
        policy(),
    )

    assert first == second


def test_deterministic_failure_order():
    inventory = make_inventory()

    first = observation(
        inventory,
        evidence_id="evidence-1",
        state=EvidenceState.CONFLICTING,
    )

    second = observation(
        inventory,
        evidence_id="evidence-2",
        state=EvidenceState.UNAVAILABLE,
    )

    outcomes = [
        evaluate_authentication(
            request(inventory, ordering),
            inventory,
            policy(),
        )
        for ordering in ((first, second), (second, first))
    ]

    assert outcomes[0] == outcomes[1]
    assert_denied(outcomes[0], R.EVIDENCE_CONFLICTING)


@pytest.mark.parametrize(
    "field,value",
    [
        ("outcome", "AUTHENTICATED"),
        ("outcome", "REFERENCE_CONSISTENT"),
        ("outcome", True),
        ("outcome", O.DENIED),
        ("reason", "REFERENCE_ONLY"),
        ("reason", R.NO_EVIDENCE),
        ("distinct_reported_factors", -1),
        ("distinct_reported_factors", 0),
        ("distinct_reported_factors", 4),
        ("distinct_reported_factors", True),
    ],
)
def test_invalid_evaluation_construction(field, value):
    inventory = make_inventory()

    result = evaluate_authentication(
        request(inventory), inventory, policy()
    )

    with pytest.raises(ValueError):
        replace(result, **{field: value})


def test_denied_result_cannot_credit_factors():
    inventory = make_inventory()

    result = evaluate_authentication(
        request(inventory, ()), inventory, policy()
    )

    with pytest.raises(ValueError):
        replace(result, distinct_reported_factors=1)


@pytest.mark.parametrize(
    "name,field,value",
    [
        ("policy", "minimum_distinct_factors", 1),
        ("observation", "factor", F.INHERENCE),
        ("request", "request_id", "changed"),
        ("result", "reason", R.NO_EVIDENCE),
    ],
)
def test_immutable_authentication_contracts(name, field, value):
    inventory = make_inventory()
    original = request(inventory)

    objects = {
        "policy": policy(),
        "observation": observation(inventory),
        "request": original,
        "result": evaluate_authentication(
            original, inventory, policy()
        ),
    }

    with pytest.raises(FrozenInstanceError):
        setattr(objects[name], field, value)


def test_no_authenticated_or_access_grant_outcome():
    assert set(O) == {
        O.DENIED,
        O.REFERENCE_CONSISTENT,
    }


def test_contracts_do_not_store_secret_fields():
    from dataclasses import fields

    forbidden = {
        "password", "secret", "token", "private_key",
        "credential", "api_key", "otp", "biometric_data",
    }

    for model in (
        AuthenticationPolicy,
        FactorObservation,
        AuthenticationRequest,
        AuthenticationEvaluation,
    ):
        assert {
            field.name for field in fields(model)
        }.isdisjoint(forbidden)


def test_repeated_evaluation_does_not_mutate_inventory():
    inventory = make_inventory()
    original = request(inventory)

    first = evaluate_authentication(
        original, inventory, policy()
    )

    second = evaluate_authentication(
        original, inventory, policy()
    )

    assert first == second
    assert inventory.revision == original.expected_inventory_revision
    assert inventory.get(KEY).identity.lifecycle is L.ACTIVE
    assert_no_authority(first)
    assert_no_authority(second)
