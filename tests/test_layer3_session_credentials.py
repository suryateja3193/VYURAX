from dataclasses import FrozenInstanceError, replace
from datetime import timedelta
from pathlib import Path
import runpy

import pytest

from backend.app.core.layer3_session_credentials import (
    CredentialReference,
    SessionReference,
    SessionCredentialRequest,
    SessionCredentialOutcome as O,
    SessionCredentialReason as R,
    ReferenceState as S,
    evaluate_session_credentials,
    validate_reference_transition,
)


H = runpy.run_path(
    str(Path(__file__).with_name("test_layer3_least_privilege.py"))
)

NOW = H["NOW"]
KEY = H["KEY"]
E = H["E"]
DEFAULT = object()


def credential(inventory, **changes):
    return replace(
        CredentialReference(
            "credential-1",
            KEY,
            1,
            inventory.revision,
            S.VALID,
            NOW - timedelta(seconds=20),
            NOW,
            NOW + timedelta(seconds=600),
        ),
        **changes,
    )


def session(inventory, **changes):
    return replace(
        SessionReference(
            "session-1",
            KEY,
            1,
            inventory.revision,
            S.VALID,
            NOW - timedelta(seconds=10),
            NOW,
            NOW + timedelta(seconds=300),
            "credential-1",
            1,
        ),
        **changes,
    )


def request(inventory, **changes):
    return replace(
        SessionCredentialRequest(
            H["request"](inventory),
            "session-1",
            1,
            "credential-1",
            1,
        ),
        **changes,
    )


def run(
    inventory=None,
    access=None,
    observed_session=DEFAULT,
    observed_credential=DEFAULT,
    selected=None,
    combined=None,
    base=None,
):
    inventory = (
        H["inventory_at"]()
        if inventory is None else inventory
    )

    if observed_session is DEFAULT:
        observed_session = session(inventory)

    if observed_credential is DEFAULT:
        observed_credential = credential(inventory)

    return evaluate_session_credentials(
        request(inventory) if access is None else access,
        inventory,
        H["policy"]() if selected is None else selected,
        H["combined_policy"]() if combined is None else combined,
        H["base_policy"]() if base is None else base,
        observed_session,
        observed_credential,
    )


def assert_restricted(result):
    for name in (
        "access_granted",
        "operationally_authorized",
        "operational_execution_authorized",
        "session_provenance_authenticated",
        "credential_provenance_authenticated",
        "credential_material_verified",
        "approval_provenance_authenticated",
        "live_session_verified",
        "session_termination_authorized",
        "credential_revocation_authorized",
        "credential_rotation_authorized",
    ):
        assert getattr(result, name) is False

    assert result.human_review_required is True


def assert_denied(result, reason):
    assert result.outcome is O.DENIED
    assert result.reason is reason
    assert_restricted(result)


def test_valid_references_permit_only_reference_evaluation():
    result = run()

    assert result.outcome is O.REFERENCE_PERMIT
    assert result.reason is R.REFERENCE_ONLY
    assert_restricted(result)


def test_evaluation_is_immutable():
    result = run()

    with pytest.raises(FrozenInstanceError):
        result.access_granted = True


def test_upstream_denial_preserved():
    assert_denied(
        run(base=H["base_policy"](E.DENY)),
        R.UPSTREAM_DENIED,
    )


def test_upstream_least_privilege_denial_preserved():
    assert_denied(
        run(selected=H["policy"](scopes=())),
        R.UPSTREAM_DENIED,
    )


def test_missing_session():
    assert_denied(
        run(observed_session=None),
        R.SESSION_MISSING,
    )


def test_missing_credential():
    assert_denied(
        run(observed_credential=None),
        R.CREDENTIAL_MISSING,
    )


@pytest.mark.parametrize(
    "state,reason",
    [
        (S.ISSUED, R.SESSION_ISSUED),
        (S.UNKNOWN, R.SESSION_UNKNOWN),
        (S.REVOKED, R.SESSION_REVOKED),
        (S.EXPIRED, R.SESSION_EXPIRED),
    ],
)
def test_nonvalid_session_states(state, reason):
    inventory = H["inventory_at"]()

    assert_denied(
        run(
            inventory,
            observed_session=session(inventory, state=state),
        ),
        reason,
    )


@pytest.mark.parametrize(
    "state,reason",
    [
        (S.ISSUED, R.CREDENTIAL_ISSUED),
        (S.UNKNOWN, R.CREDENTIAL_UNKNOWN),
        (S.REVOKED, R.CREDENTIAL_REVOKED),
        (S.EXPIRED, R.CREDENTIAL_EXPIRED),
    ],
)
def test_nonvalid_credential_states(state, reason):
    inventory = H["inventory_at"]()

    assert_denied(
        run(
            inventory,
            observed_credential=credential(inventory, state=state),
        ),
        reason,
    )


@pytest.mark.parametrize(
    "changes",
    [
        {"reference": "other-session"},
        {"revision": 2},
    ],
)
def test_session_binding(changes):
    inventory = H["inventory_at"]()

    assert_denied(
        run(
            inventory,
            observed_session=session(inventory, **changes),
        ),
        R.SESSION_BINDING_MISMATCH,
    )


@pytest.mark.parametrize(
    "changes",
    [
        {"reference": "other-credential"},
        {"revision": 2},
    ],
)
def test_credential_binding(changes):
    inventory = H["inventory_at"]()

    assert_denied(
        run(
            inventory,
            observed_credential=credential(inventory, **changes),
        ),
        R.CREDENTIAL_BINDING_MISMATCH,
    )


@pytest.mark.parametrize("kind", ["session", "credential"])
def test_cross_subject_binding_denied(kind):
    inventory = H["inventory_at"]()
    other = replace(KEY, identity_id="other-identity")

    if kind == "session":
        result = run(
            inventory,
            observed_session=session(inventory, subject=other),
        )
    else:
        result = run(
            inventory,
            observed_credential=credential(inventory, subject=other),
        )

    assert_denied(result, R.SUBJECT_MISMATCH)


@pytest.mark.parametrize("kind", ["session", "credential"])
@pytest.mark.parametrize("offset", [-1, 1])
def test_inventory_revision_binding(kind, offset):
    inventory = H["inventory_at"]()
    revision = inventory.revision + offset

    if kind == "session":
        result = run(
            inventory,
            observed_session=session(
                inventory,
                inventory_revision=revision,
            ),
        )
    else:
        result = run(
            inventory,
            observed_credential=credential(
                inventory,
                inventory_revision=revision,
            ),
        )

    assert_denied(result, R.INVENTORY_REVISION_MISMATCH)


@pytest.mark.parametrize(
    "changes",
    [
        {"credential_reference": "different-credential"},
        {"credential_revision": 2},
    ],
)
def test_session_credential_binding(changes):
    inventory = H["inventory_at"]()

    assert_denied(
        run(
            inventory,
            observed_session=session(inventory, **changes),
        ),
        R.SESSION_CREDENTIAL_MISMATCH,
    )


@pytest.mark.parametrize("seconds", [0, 1])
def test_session_expiration_boundary(seconds):
    inventory = H["inventory_at"]()

    assert_denied(
        run(
            inventory,
            observed_session=session(
                inventory,
                expires_at=NOW + timedelta(seconds=seconds),
            ),
        ),
        R.SESSION_EXPIRED,
    )


@pytest.mark.parametrize("seconds", [0, 1])
def test_credential_expiration_boundary(seconds):
    inventory = H["inventory_at"]()

    assert_denied(
        run(
            inventory,
            observed_credential=credential(
                inventory,
                expires_at=NOW + timedelta(seconds=seconds),
            ),
        ),
        R.CREDENTIAL_EXPIRED,
    )


@pytest.mark.parametrize("kind", ["session", "credential"])
def test_future_observation(kind):
    inventory = H["inventory_at"]()
    future = NOW + timedelta(seconds=2)

    if kind == "session":
        result = run(
            inventory,
            observed_session=session(
                inventory,
                observed_at=future,
            ),
        )
    else:
        result = run(
            inventory,
            observed_credential=credential(
                inventory,
                observed_at=future,
            ),
        )

    assert_denied(result, R.FUTURE_EVIDENCE)


@pytest.mark.parametrize("kind", ["session", "credential"])
@pytest.mark.parametrize("seconds", [299, 300, 301])
def test_observation_freshness(kind, seconds):
    inventory = H["inventory_at"]()

    observation = NOW + timedelta(seconds=1-seconds)
    issued = NOW - timedelta(seconds=400)

    if kind == "session":
        result = run(
            inventory,
            observed_session=session(
                inventory,
                observed_at=observation,
                issued_at=issued,
            ),
            observed_credential=credential(
                inventory,
                issued_at=issued,
            ),
        )
    else:
        result = run(
            inventory,
            observed_credential=credential(
                inventory,
                observed_at=observation,
                issued_at=issued,
            ),
        )

    if seconds < 300:
        assert result.outcome is O.REFERENCE_PERMIT
        assert_restricted(result)
    else:
        assert_denied(result, R.STALE_EVIDENCE)


def test_session_cannot_outlive_credential():
    inventory = H["inventory_at"]()

    assert_denied(
        run(
            inventory,
            observed_session=session(
                inventory,
                expires_at=NOW + timedelta(seconds=601),
            ),
        ),
        R.LIFETIME_CONFLICT,
    )


def test_session_cannot_predate_credential():
    inventory = H["inventory_at"]()

    assert_denied(
        run(
            inventory,
            observed_session=session(
                inventory,
                issued_at=NOW - timedelta(seconds=21),
            ),
        ),
        R.LIFETIME_CONFLICT,
    )


@pytest.mark.parametrize(
    "bad",
    [None, True, 1, "", "*", "a b", "x" * 129],
)
@pytest.mark.parametrize("kind", ["session", "credential"])
def test_invalid_reference_identifiers(bad, kind):
    inventory = H["inventory_at"]()

    factory = session if kind == "session" else credential

    with pytest.raises(ValueError):
        factory(inventory, reference=bad)


@pytest.mark.parametrize(
    "bad",
    [None, True, 0, -1, "1", 2**63],
)
@pytest.mark.parametrize("kind", ["session", "credential"])
def test_invalid_reference_revisions(bad, kind):
    inventory = H["inventory_at"]()

    factory = session if kind == "session" else credential

    with pytest.raises(ValueError):
        factory(inventory, revision=bad)


@pytest.mark.parametrize(
    "bad",
    [None, True, 1, "VALID", {}],
)
@pytest.mark.parametrize("kind", ["session", "credential"])
def test_invalid_reference_states(bad, kind):
    inventory = H["inventory_at"]()

    factory = session if kind == "session" else credential

    with pytest.raises(ValueError):
        factory(inventory, state=bad)


@pytest.mark.parametrize(
    "field",
    ["issued_at", "observed_at", "expires_at"],
)
@pytest.mark.parametrize("kind", ["session", "credential"])
def test_naive_timestamp_denied(field, kind):
    inventory = H["inventory_at"]()

    factory = session if kind == "session" else credential

    with pytest.raises(ValueError):
        factory(
            inventory,
            **{field: NOW.replace(tzinfo=None)},
        )


@pytest.mark.parametrize("kind", ["session", "credential"])
def test_invalid_lifetime(kind):
    inventory = H["inventory_at"]()
    factory = session if kind == "session" else credential

    with pytest.raises(ValueError):
        factory(
            inventory,
            expires_at=NOW - timedelta(seconds=30),
        )


@pytest.mark.parametrize("kind", ["session", "credential"])
def test_observation_cannot_precede_issuance(kind):
    inventory = H["inventory_at"]()
    factory = session if kind == "session" else credential

    with pytest.raises(ValueError):
        factory(
            inventory,
            observed_at=NOW - timedelta(seconds=40),
        )


@pytest.mark.parametrize("bad", [True, 1, {}, "reference"])
def test_invalid_session_object(bad):
    with pytest.raises(ValueError):
        run(observed_session=bad)


@pytest.mark.parametrize("bad", [True, 1, {}, "reference"])
def test_invalid_credential_object(bad):
    with pytest.raises(ValueError):
        run(observed_credential=bad)


@pytest.mark.parametrize(
    "old_state,new_state",
    [
        (S.ISSUED, S.VALID),
        (S.ISSUED, S.REVOKED),
        (S.ISSUED, S.UNKNOWN),
        (S.VALID, S.VALID),
        (S.VALID, S.UNKNOWN),
        (S.VALID, S.REVOKED),
        (S.UNKNOWN, S.UNKNOWN),
        (S.UNKNOWN, S.REVOKED),
    ],
)
@pytest.mark.parametrize("kind", ["session", "credential"])
def test_allowed_reference_transitions(old_state, new_state, kind):
    inventory = H["inventory_at"]()
    factory = session if kind == "session" else credential

    previous = factory(inventory, state=old_state)

    current = replace(
        previous,
        state=new_state,
        revision=2,
        observed_at=NOW + timedelta(seconds=1),
    )

    assert validate_reference_transition(previous, current) is None
    assert previous.revision == 1
    assert previous.state is old_state


@pytest.mark.parametrize(
    "old_state",
    [S.ISSUED, S.VALID, S.UNKNOWN],
)
@pytest.mark.parametrize("kind", ["session", "credential"])
def test_expiration_transition_at_boundary(old_state, kind):
    inventory = H["inventory_at"]()
    factory = session if kind == "session" else credential

    previous = factory(inventory, state=old_state)

    current = replace(
        previous,
        state=S.EXPIRED,
        revision=2,
        observed_at=previous.expires_at,
    )

    assert validate_reference_transition(previous, current) is None


@pytest.mark.parametrize("terminal", [S.REVOKED, S.EXPIRED])
@pytest.mark.parametrize("new_state", list(S))
@pytest.mark.parametrize("kind", ["session", "credential"])
def test_terminal_state_cannot_transition(terminal, new_state, kind):
    inventory = H["inventory_at"]()
    factory = session if kind == "session" else credential

    previous = factory(inventory, state=terminal)

    current = replace(
        previous,
        revision=2,
        observed_at=NOW + timedelta(seconds=1),
        state=new_state,
    )

    with pytest.raises(ValueError):
        validate_reference_transition(previous, current)


@pytest.mark.parametrize("kind", ["session", "credential"])
def test_unknown_cannot_restore_validity(kind):
    inventory = H["inventory_at"]()
    factory = session if kind == "session" else credential

    previous = factory(inventory, state=S.UNKNOWN)

    current = replace(
        previous,
        revision=2,
        observed_at=NOW + timedelta(seconds=1),
        state=S.VALID,
    )

    with pytest.raises(ValueError):
        validate_reference_transition(previous, current)


@pytest.mark.parametrize("revision", [1, 3, 4])
def test_nonsequential_revision_denied(revision):
    inventory = H["inventory_at"]()
    previous = session(inventory)

    current = replace(
        previous,
        revision=revision,
        observed_at=NOW + timedelta(seconds=1),
    )

    with pytest.raises(ValueError):
        validate_reference_transition(previous, current)


@pytest.mark.parametrize(
    "changes",
    [
        {"reference": "other-session"},
        {"subject": replace(KEY, identity_id="another-subject")},
        {"issued_at": NOW - timedelta(seconds=11)},
        {"expires_at": NOW + timedelta(seconds=301)},
        {"credential_reference": "other-credential"},
        {"credential_revision": 2},
    ],
)
def test_immutable_session_binding(changes):
    inventory = H["inventory_at"]()
    previous = session(inventory)

    current = replace(
        previous,
        revision=2,
        observed_at=NOW + timedelta(seconds=1),
        **changes,
    )

    with pytest.raises(ValueError):
        validate_reference_transition(previous, current)


@pytest.mark.parametrize("seconds", [-1, 0])
def test_observation_time_rollback(seconds):
    inventory = H["inventory_at"]()
    previous = session(inventory)

    current = replace(
        previous,
        revision=2,
        observed_at=NOW + timedelta(seconds=seconds),
    )

    with pytest.raises(ValueError):
        validate_reference_transition(previous, current)


def test_inventory_revision_rollback():
    inventory = H["inventory_at"]()
    previous = credential(inventory)

    current = replace(
        previous,
        revision=2,
        inventory_revision=inventory.revision - 1,
        observed_at=NOW + timedelta(seconds=1),
    )

    with pytest.raises(ValueError):
        validate_reference_transition(previous, current)


def test_premature_expiration_transition_denied():
    inventory = H["inventory_at"]()
    previous = session(inventory)

    current = replace(
        previous,
        revision=2,
        observed_at=NOW + timedelta(seconds=1),
        state=S.EXPIRED,
    )

    with pytest.raises(ValueError):
        validate_reference_transition(previous, current)


def test_expired_observation_cannot_become_valid():
    inventory = H["inventory_at"]()
    previous = session(inventory, state=S.ISSUED)

    current = replace(
        previous,
        revision=2,
        observed_at=previous.expires_at,
        state=S.VALID,
    )

    with pytest.raises(ValueError):
        validate_reference_transition(previous, current)


def test_reference_type_change_denied():
    inventory = H["inventory_at"]()

    with pytest.raises(ValueError):
        validate_reference_transition(
            session(inventory),
            credential(inventory),
        )


def test_reference_observation_is_immutable():
    inventory = H["inventory_at"]()
    original = credential(inventory)

    with pytest.raises(FrozenInstanceError):
        original.state = S.VALID


def test_revoked_credential_cannot_be_bypassed_by_valid_session():
    inventory = H["inventory_at"]()

    assert_denied(
        run(
            inventory,
            observed_session=session(inventory),
            observed_credential=credential(
                inventory,
                state=S.REVOKED,
            ),
        ),
        R.CREDENTIAL_REVOKED,
    )


def test_credential_revision_change_invalidates_old_session_binding():
    inventory = H["inventory_at"]()

    assert_denied(
        run(
            inventory,
            access=request(
                inventory,
                expected_credential_revision=2,
            ),
            observed_credential=credential(
                inventory,
                revision=2,
            ),
        ),
        R.SESSION_CREDENTIAL_MISMATCH,
    )


@pytest.mark.parametrize("bad", [None, True, {}, "request"])
def test_invalid_evaluation_request(bad):
    inventory = H["inventory_at"]()

    with pytest.raises(ValueError):
        evaluate_session_credentials(
            bad,
            inventory,
            H["policy"](),
            H["combined_policy"](),
            H["base_policy"](),
        )


def test_no_secret_material_in_reference_model():
    inventory = H["inventory_at"]()

    reference = credential(inventory)

    for attribute in (
        "password",
        "secret",
        "token",
        "private_key",
        "credential_material",
    ):
        assert not hasattr(reference, attribute)


def test_no_live_access_or_revocation_authority():
    assert_restricted(run())
